package main

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	// 引入 Mihomo 内核依赖
	constant "github.com/metacubex/mihomo/constant/provider"
	ruleProvider "github.com/metacubex/mihomo/rules/provider"
)

const maxFileSize = 2048 * 1024 // 2048KB 限制

type RuleLine struct {
	Raw       string
	RuleType  string
	Value     string
	UniqueKey string
	IsComment bool
}

func parseRuleLine(raw string) RuleLine {
	line := strings.TrimSpace(raw)
	if line == "" || strings.HasPrefix(line, "#") {
		return RuleLine{Raw: raw, IsComment: true}
	}

	cleanLine := line
	if idx := strings.Index(cleanLine, " //"); idx != -1 {
		cleanLine = strings.TrimSpace(cleanLine[:idx])
	}

	parts := strings.Split(cleanLine, ",")
	if len(parts) >= 2 {
		rType := strings.ToUpper(strings.TrimSpace(parts[0]))
		rVal := strings.TrimSpace(parts[1])
		rType = strings.ReplaceAll(rType, "_", "-")

		uniqueValue := rVal
		if len(parts) > 2 {
			uniqueValue += "," + strings.TrimSpace(strings.Join(parts[2:], ","))
		}

		return RuleLine{
			Raw:       raw,
			RuleType:  rType,
			Value:     rVal,
			UniqueKey: rType + "," + uniqueValue,
		}
	}

	return RuleLine{Raw: raw, IsComment: false}
}

// =====================================================================
// 核心逻辑：智能后缀 / IP网段 包含判断 (附带顶级域名保护机制)
// =====================================================================
func isAbsorbedBySuffix(domain string, pool map[string]bool, isDomainRule bool) (bool, string) {
	checkDomain := domain

	// 如果是 DOMAIN 规则，首先检查它本身是否在后缀池中
	if isDomainRule && pool[checkDomain] {
		return true, checkDomain
	}

	// 逐级向上寻找父域名
	for {
		idx := strings.Index(checkDomain, ".")
		if idx == -1 {
			break
		}
		checkDomain = checkDomain[idx+1:]

		// 【顶级域名保护机制】：防止 `cn` 或 `com` 无差别吞噬一切。
		// 只有包含 "." 的域名（如 baidu.cn, com.cn）才有资格作为父级吞噬子域名。
		if !strings.Contains(checkDomain, ".") {
			break
		}

		if pool[checkDomain] {
			return true, checkDomain
		}
	}
	return false, ""
}

func buildSuffixPool(rawSuffixes []string) map[string]bool {
	sort.Slice(rawSuffixes, func(i, j int) bool {
		if len(rawSuffixes[i]) == len(rawSuffixes[j]) {
			return rawSuffixes[i] < rawSuffixes[j]
		}
		return len(rawSuffixes[i]) < len(rawSuffixes[j])
	})

	validSuffixes := make(map[string]bool)
	for _, d := range rawSuffixes {
		absorbed, _ := isAbsorbedBySuffix(d, validSuffixes, false)
		if !absorbed {
			validSuffixes[d] = true
		}
	}
	return validSuffixes
}

func buildPrefixPool(rawCIDRs []string) []netip.Prefix {
	var parsed []netip.Prefix
	for _, c := range rawCIDRs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			continue
		}
		parsed = append(parsed, p.Masked())
	}

	sort.Slice(parsed, func(i, j int) bool {
		if parsed[i].Bits() == parsed[j].Bits() {
			return parsed[i].String() < parsed[j].String()
		}
		return parsed[i].Bits() < parsed[j].Bits()
	})

	var validPrefixes []netip.Prefix
	for _, p := range parsed {
		absorbed := false
		for _, parent := range validPrefixes {
			if parent.Addr().Is4() == p.Addr().Is4() && parent.Bits() < p.Bits() && parent.Contains(p.Addr()) {
				absorbed = true
				break
			}
		}
		if !absorbed {
			validPrefixes = append(validPrefixes, p)
		}
	}
	return validPrefixes
}

func isAbsorbedByPrefix(cidr string, pool []netip.Prefix) (bool, string) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false, ""
	}
	p = p.Masked()
	for _, parent := range pool {
		if parent.Addr().Is4() == p.Addr().Is4() && parent.Bits() < p.Bits() && parent.Contains(p.Addr()) {
			return true, parent.String()
		}
	}
	return false, ""
}

// =====================================================================
// 通用 MRS 编译辅助函数 (自动拆分 Domain 与 IP-CIDR)
// - 存在域名规则 -> 输出 <baseName>.mrs
// - 存在 IP 规则  -> 额外输出 <baseName>_IP.mrs
// =====================================================================
func writeMrsFile(outPath string, payloads []string, behavior constant.RuleBehavior) error {
	outFile, err := os.Create(outPath)
	if err != nil {
		return err
	}
	defer outFile.Close()

	return func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("%v", r)
			}
		}()
		return ruleProvider.ConvertToMrs([]byte(strings.Join(payloads, "\n")), behavior, constant.TextRule, outFile)
	}()
}

func compileMrsFromRules(baseName string, activeRules []RuleLine, mrsDir string) {
	os.MkdirAll(mrsDir, 0755)

	var domainPayloads []string
	domainSet := make(map[string]bool)

	var ipPayloads []string
	ipSet := make(map[string]bool)

	for _, rl := range activeRules {
		switch rl.RuleType {
		case "DOMAIN", "DOMAIN-SUFFIX":
			p := rl.Value
			if rl.RuleType == "DOMAIN-SUFFIX" {
				p = "+." + strings.TrimPrefix(p, ".")
			}
			if !domainSet[p] {
				domainSet[p] = true
				domainPayloads = append(domainPayloads, p)
			}
		case "IP-CIDR", "IP-CIDR6":
			if parsed, err := netip.ParsePrefix(rl.Value); err == nil {
				cidr := parsed.Masked().String()
				if !ipSet[cidr] {
					ipSet[cidr] = true
					ipPayloads = append(ipPayloads, cidr)
				}
			}
		}
	}

	if len(domainPayloads) > 0 {
		targetName := baseName + ".mrs"
		outPath := filepath.Join(mrsDir, targetName)
		if err := writeMrsFile(outPath, domainPayloads, constant.Domain); err != nil {
			fmt.Printf("     ❌ [%s] Domain MRS 编译失败: %v\n", targetName, err)
		} else {
			fmt.Printf("     📦 [%s] Domain MRS 已生成 (%d 条)\n", targetName, len(domainPayloads))
		}
	}

	if len(ipPayloads) > 0 {
		ipTargetName := baseName + "_IP.mrs"
		ipOutPath := filepath.Join(mrsDir, ipTargetName)
		if err := writeMrsFile(ipOutPath, ipPayloads, constant.IPCIDR); err != nil {
			fmt.Printf("     ❌ [%s] IP-CIDR MRS 编译失败: %v\n", ipTargetName, err)
		} else {
			fmt.Printf("     📦 [%s] IP-CIDR MRS 已生成 (%d 条)\n", ipTargetName, len(ipPayloads))
		}
	}
}

// =====================================================================
// 1. 策略文件去重 + 自动同步输出 MRS (源规则不变，冗余项仅注释)
// =====================================================================
func processSingleFiles(inputFiles []string, rulesDir, mrsDir string) error {
	os.MkdirAll(rulesDir, 0755)
	os.MkdirAll(mrsDir, 0755)
	fmt.Println("▶️ [阶段 1/3] 正在执行单文件去重并自动编译 MRS...")

	for _, fileName := range inputFiles {
		file, err := os.Open(fileName)
		if err != nil {
			fmt.Printf("  ⚠️ 无法打开源文件 %s: %v\n", fileName, err)
			continue
		}

		var lines []RuleLine
		var localRawSuffixes []string
		var localRawCIDRs []string
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			rl := parseRuleLine(scanner.Text())
			lines = append(lines, rl)
			if rl.RuleType == "DOMAIN-SUFFIX" {
				localRawSuffixes = append(localRawSuffixes, rl.Value)
			} else if rl.RuleType == "IP-CIDR" || rl.RuleType == "IP-CIDR6" {
				localRawCIDRs = append(localRawCIDRs, rl.Value)
			}
		}
		file.Close()

		localSuffixPool := buildSuffixPool(localRawSuffixes)
		localPrefixPool := buildPrefixPool(localRawCIDRs)
		localWritten := make(map[string]bool)
		var activeRules []RuleLine

		pureName := strings.TrimSuffix(filepath.Base(fileName), ".list")
		basePath := filepath.Join(rulesDir, pureName)
		outputFileName := fmt.Sprintf("%s.list", basePath)
		outFile, _ := os.Create(outputFileName)
		writer := bufio.NewWriter(outFile)

		header := fmt.Sprintf("#去重后的规则, 来源: https://github.com/ACL4SSR/ACL4SSR\n# 生成时间: %s\n\n", time.Now().Format("2006-01-02 15:04:05"))
		writer.WriteString(header)
		currentSize := len(header)
		fileIndex := 1

		for _, line := range lines {
			if line.IsComment || line.RuleType == "" {
				formatted := line.Raw + "\n"
				writer.WriteString(formatted)
				currentSize += len(formatted)
				continue
			}

			if localWritten[line.UniqueKey] {
				duplicateNote := fmt.Sprintf("# %s  # [文件内完全重复]\n", line.Raw)
				writer.WriteString(duplicateNote)
				currentSize += len(duplicateNote)
				continue
			}

			redundantNote := ""
			if line.RuleType == "DOMAIN-SUFFIX" {
				absorbed, parent := isAbsorbedBySuffix(line.Value, localSuffixPool, false)
				if absorbed {
					redundantNote = fmt.Sprintf("# %s  # [层级冗余] 已被本文件内 DOMAIN-SUFFIX,%s 包含\n", line.Raw, parent)
				}
			} else if line.RuleType == "DOMAIN" {
				absorbed, parent := isAbsorbedBySuffix(line.Value, localSuffixPool, true)
				if absorbed {
					redundantNote = fmt.Sprintf("# %s  # [降维冗余] 已被本文件内 DOMAIN-SUFFIX,%s 包含\n", line.Raw, parent)
				}
			} else if line.RuleType == "IP-CIDR" || line.RuleType == "IP-CIDR6" {
				absorbed, parent := isAbsorbedByPrefix(line.Value, localPrefixPool)
				if absorbed {
					redundantNote = fmt.Sprintf("# %s  # [IP网段冗余] 已被本文件内 %s,%s 包含\n", line.Raw, line.RuleType, parent)
				}
			}

			if redundantNote != "" {
				writer.WriteString(redundantNote)
				currentSize += len(redundantNote)
				continue
			}

			localWritten[line.UniqueKey] = true
			activeRules = append(activeRules, line)
			formattedLine := line.Raw + "\n"

			if currentSize+len(formattedLine) > maxFileSize {
				writer.Flush()
				outFile.Close()
				if fileIndex == 1 {
					os.Rename(outputFileName, fmt.Sprintf("%s_1.list", basePath))
				}
				fileIndex++
				outputFileName = fmt.Sprintf("%s_%d.list", basePath, fileIndex)
				outFile, _ = os.Create(outputFileName)
				writer = bufio.NewWriter(outFile)
				writer.WriteString(header)
				currentSize = len(header)
			}

			writer.WriteString(formattedLine)
			currentSize += len(formattedLine)
		}
		writer.Flush()
		outFile.Close()

		if fileIndex == 1 {
			originalName := fmt.Sprintf("%s.list", basePath)
			if _, err := os.Stat(fmt.Sprintf("%s_1.list", basePath)); err == nil {
				os.Rename(fmt.Sprintf("%s_1.list", basePath), originalName)
			}
		}
		fmt.Printf("  ✅ [%s] 单文件去重完成\n", pureName)

		// 自动同步编译对应的 MRS（自动拆分 Domain 与 IP）
		compileMrsFromRules(pureName, activeRules, mrsDir)
	}
	return nil
}

// =====================================================================
// 2. 去广告合集生成 (全局跨文件) + 自动输出 AdBlock.mrs
// =====================================================================
func buildGlobalAdBlock(inputFiles []string, rulesDir, mrsDir string) error {
	fmt.Println("\n▶️ [阶段 2/3] 正在构建去广告合集 (MOSDNS / AdBlock / MRS)...")
	os.MkdirAll(rulesDir, 0755)
	os.MkdirAll(mrsDir, 0755)

	var allLines []RuleLine
	var globalRawSuffixes []string
	var globalRawCIDRs []string

	for _, fileName := range inputFiles {
		file, err := os.Open(fileName)
		if err != nil {
			fmt.Printf("  ⚠️ 无法打开源文件 %s: %v\n", fileName, err)
			continue
		}
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			rl := parseRuleLine(scanner.Text())
			if !rl.IsComment && rl.RuleType != "" {
				allLines = append(allLines, rl)
				if rl.RuleType == "DOMAIN-SUFFIX" {
					globalRawSuffixes = append(globalRawSuffixes, rl.Value)
				} else if rl.RuleType == "IP-CIDR" || rl.RuleType == "IP-CIDR6" {
					globalRawCIDRs = append(globalRawCIDRs, rl.Value)
				}
			}
		}
		file.Close()
	}

	globalSuffixPool := buildSuffixPool(globalRawSuffixes)
	globalPrefixPool := buildPrefixPool(globalRawCIDRs)

	var clashAdRules []string
	var activeRules []RuleLine
	var mosdnsKeyword, mosdnsDomain, mosdnsFull, mosdnsIp []string
	uniqueOutput := make(map[string]bool)

	for _, rl := range allLines {
		if uniqueOutput[rl.UniqueKey] {
			clashAdRules = append(clashAdRules, fmt.Sprintf("# %s  # [全局完全重复]", rl.Raw))
			continue
		}

		redundantNote := ""
		if rl.RuleType == "DOMAIN-SUFFIX" {
			absorbed, parent := isAbsorbedBySuffix(rl.Value, globalSuffixPool, false)
			if absorbed {
				redundantNote = fmt.Sprintf("# %s  # [全局层级冗余] 被全局 DOMAIN-SUFFIX,%s 包含", rl.Raw, parent)
			}
		} else if rl.RuleType == "DOMAIN" {
			absorbed, parent := isAbsorbedBySuffix(rl.Value, globalSuffixPool, true)
			if absorbed {
				redundantNote = fmt.Sprintf("# %s  # [全局降维冗余] 被全局 DOMAIN-SUFFIX,%s 包含", rl.Raw, parent)
			}
		} else if rl.RuleType == "IP-CIDR" || rl.RuleType == "IP-CIDR6" {
			absorbed, parent := isAbsorbedByPrefix(rl.Value, globalPrefixPool)
			if absorbed {
				redundantNote = fmt.Sprintf("# %s  # [全局IP网段冗余] 被全局 %s,%s 包含", rl.Raw, rl.RuleType, parent)
			}
		}

		if redundantNote != "" {
			clashAdRules = append(clashAdRules, redundantNote)
			continue
		}

		uniqueOutput[rl.UniqueKey] = true
		activeRules = append(activeRules, rl)
		clashAdRules = append(clashAdRules, rl.Raw)

		var mosdnsStr string
		isIp := false
		switch rl.RuleType {
		case "DOMAIN":
			mosdnsStr = "full:" + rl.Value
		case "DOMAIN-SUFFIX":
			mosdnsStr = "domain:" + rl.Value
		case "KEYWORD", "DOMAIN-KEYWORD":
			mosdnsStr = "keyword:" + rl.Value
		case "IP-CIDR", "IP-CIDR6":
			mosdnsStr = rl.Value
			isIp = true
		}

		if mosdnsStr != "" {
			if isIp {
				mosdnsIp = append(mosdnsIp, mosdnsStr)
			} else if rl.RuleType == "DOMAIN" {
				mosdnsFull = append(mosdnsFull, mosdnsStr)
			} else if rl.RuleType == "DOMAIN-SUFFIX" {
				mosdnsDomain = append(mosdnsDomain, mosdnsStr)
			} else {
				mosdnsKeyword = append(mosdnsKeyword, mosdnsStr)
			}
		}
	}

	clashOutPath := filepath.Join(rulesDir, "Adblock.list")
	clashFile, _ := os.Create(clashOutPath)
	cw := bufio.NewWriter(clashFile)
	fmt.Fprintf(cw, "# 全局去重广告拦截合集\n# 生成时间: %s\n# 包含原始记录: %d 条\n\n", time.Now().Format("2006-01-02 15:04:05"), len(clashAdRules))
	cw.WriteString(strings.Join(clashAdRules, "\n") + "\n")
	cw.Flush()
	clashFile.Close()
	fmt.Printf("  ✅ [%s] 已生成\n", clashOutPath)

	sort.Strings(mosdnsKeyword)
	sort.Strings(mosdnsDomain)
	sort.Strings(mosdnsFull)
	sort.Strings(mosdnsIp)

	mosdnsOutPath := filepath.Join(rulesDir, "mosdns_rules.txt")
	mosdnsFile, _ := os.Create(mosdnsOutPath)
	mw := bufio.NewWriter(mosdnsFile)
	fmt.Fprintf(mw, "# MOSDNS 规则生成时间: %s\n# 有效规则统计 - Keyword: %d, Domain: %d, Full: %d, IP-CIDR: %d\n\n",
		time.Now().Format("2006-01-02 15:04:05"),
		len(mosdnsKeyword), len(mosdnsDomain), len(mosdnsFull), len(mosdnsIp))

	fmt.Fprintf(mw, "# 关键字规则\n%s\n\n# 域名规则\n%s\n\n# 全匹配\n%s\n",
		strings.Join(mosdnsKeyword, "\n"), strings.Join(mosdnsDomain, "\n"), strings.Join(mosdnsFull, "\n"))

	if len(mosdnsIp) > 0 {
		fmt.Fprintf(mw, "\n# IP-CIDR 规则\n%s\n", strings.Join(mosdnsIp, "\n"))
	}
	mw.Flush()
	mosdnsFile.Close()
	fmt.Printf("  ✅ [%s] 已生成\n", mosdnsOutPath)

	// 自动编译 AdBlock.mrs（保持大写 B 兼容现有订阅配置）
	compileMrsFromRules("AdBlock", activeRules, mrsDir)

	return nil
}

// =====================================================================
//  3. NoQUIC (禁用 UDP 443) 规则生成模块
//     注意：Mihomo 的 MRS 格式不支持 AND/NETWORK/DST-PORT 逻辑规则，
//     因此 NoQUIC 规则仅输出为 classical .list 格式保留在 ./Rules 下
//
// =====================================================================
type NoQuicTask struct {
	TargetName string   // 输出的 NoQUIC 文件名，如 GoogleNoQUIC.list
	Sources    []string // 输入源规则列表（支持单文件或多文件合并）
}

func isSupportedNoQuicType(rType string) bool {
	switch rType {
	case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX", "IP-CIDR", "IP-CIDR6":
		return true
	default:
		return false
	}
}

func buildNoQuicRules(tasks []NoQuicTask, outputDir string) error {
	os.MkdirAll(outputDir, 0755)
	fmt.Println("\n▶️ [阶段 3/3] 正在生成 NoQUIC (UDP 443 拦截) 规则集...")

	for _, task := range tasks {
		var allLines []RuleLine
		var rawSuffixes []string
		var rawCIDRs []string

		for i, source := range task.Sources {
			file, err := os.Open(source)
			if err != nil {
				fmt.Printf("  ⚠️ 无法打开源文件 %s: %v\n", source, err)
				continue
			}

			if len(task.Sources) > 1 {
				if i > 0 {
					allLines = append(allLines, RuleLine{Raw: "", IsComment: true})
				}
				allLines = append(allLines, RuleLine{
					Raw:       fmt.Sprintf("# ===== 来源文件: %s =====", filepath.Base(source)),
					IsComment: true,
				})
			}

			scanner := bufio.NewScanner(file)
			for scanner.Scan() {
				rl := parseRuleLine(scanner.Text())
				allLines = append(allLines, rl)
				if rl.IsComment || rl.RuleType == "" {
					continue
				}
				switch rl.RuleType {
				case "DOMAIN-SUFFIX":
					rawSuffixes = append(rawSuffixes, rl.Value)
				case "IP-CIDR", "IP-CIDR6":
					rawCIDRs = append(rawCIDRs, rl.Value)
				}
			}
			file.Close()
		}

		suffixPool := buildSuffixPool(rawSuffixes)
		prefixPool := buildPrefixPool(rawCIDRs)
		written := make(map[string]bool)

		outPath := filepath.Join(outputDir, task.TargetName)
		outFile, err := os.Create(outPath)
		if err != nil {
			fmt.Printf("  ❌ 无法创建输出文件 %s: %v\n", outPath, err)
			continue
		}
		writer := bufio.NewWriter(outFile)

		fmt.Fprintf(writer, "# NoQUIC (禁用 UDP 443) 规则集\n")
		fmt.Fprintf(writer, "# 源文件: %s\n", strings.Join(task.Sources, ", "))
		fmt.Fprintf(writer, "# 生成时间: %s\n", time.Now().Format("2006-01-02 15:04:05"))

		activeCount := 0
		commentedCount := 0

		for _, line := range allLines {
			if line.IsComment || line.RuleType == "" {
				writer.WriteString(line.Raw + "\n")
				continue
			}

			// 兼容旧写法 KEYWORD -> DOMAIN-KEYWORD
			ruleType := line.RuleType
			uniqueKey := line.UniqueKey
			if ruleType == "KEYWORD" {
				ruleType = "DOMAIN-KEYWORD"
				uniqueKey = "DOMAIN-KEYWORD," + line.Value
			}

			if !isSupportedNoQuicType(ruleType) {
				fmt.Fprintf(writer, "# %s  # [跳过转换] 不支持转换为 NoQUIC 的规则类型\n", line.Raw)
				commentedCount++
				continue
			}

			if written[uniqueKey] {
				fmt.Fprintf(writer, "# %s  # [完全重复]\n", line.Raw)
				commentedCount++
				continue
			}

			redundantNote := ""
			switch ruleType {
			case "DOMAIN-SUFFIX":
				if absorbed, parent := isAbsorbedBySuffix(line.Value, suffixPool, false); absorbed {
					redundantNote = fmt.Sprintf("# %s  # [层级冗余] 已被 DOMAIN-SUFFIX,%s 包含\n", line.Raw, parent)
				}
			case "DOMAIN":
				if absorbed, parent := isAbsorbedBySuffix(line.Value, suffixPool, true); absorbed {
					redundantNote = fmt.Sprintf("# %s  # [降维冗余] 已被 DOMAIN-SUFFIX,%s 包含\n", line.Raw, parent)
				}
			case "IP-CIDR", "IP-CIDR6":
				if absorbed, parent := isAbsorbedByPrefix(line.Value, prefixPool); absorbed {
					redundantNote = fmt.Sprintf("# %s  # [IP网段冗余] 已被 %s,%s 包含\n", line.Raw, ruleType, parent)
				}
			}

			if redundantNote != "" {
				writer.WriteString(redundantNote)
				commentedCount++
				continue
			}

			written[uniqueKey] = true
			fmt.Fprintf(writer, "AND,((NETWORK,UDP),(DST-PORT,443),(%s))\n", uniqueKey)
			activeCount++
		}

		writer.Flush()
		outFile.Close()
		fmt.Printf("  ✅ [%s] 已生成 (有效规则: %d 条, 注释冗余/跳过: %d 条)\n", outPath, activeCount, commentedCount)
	}

	return nil
}

func main() {
	fmt.Println("🚀 开始执行自动化规则构建任务...")

	// 1. 单文件去重输入列表（自动在 ./Rules 生成 .list，并同步在 ./Mrs 生成 .mrs 与 _IP.mrs）
	singleProcessFiles := []string{
		"./MyCN.list",
		"./MyProxy.list",
		"./AI.list",
		"./Google.list",
		"./ProxyMedia.list",
		"./Microsoft.list",
		"./ProxyGFW.list",
		"./Apple.list",
		"./ChinaDomain.list",
		"./BlockiOSUpdate.list",
	}
	processSingleFiles(singleProcessFiles, "./Rules", "./Mrs")

	// 2. 全局去广告输入列表（自动生成 Adblock.list、mosdns_rules.txt 及 AdBlock.mrs）
	adBlockSources := []string{
		"./BanProgramAD.list",
		"./BanAD.list",
		"./BanEasyList.list",
		"./BanEasyListChina.list",
		"./BanEasyPrivacy.list",
	}
	buildGlobalAdBlock(adBlockSources, "./Rules", "./Mrs")

	// 3. NoQUIC (禁用 UDP 443) 规则生成输入列表
	// 提示：MRS 不支持逻辑规则，因此输出为 .list 保留在 ./Rules 下
	noQuicTasks := []NoQuicTask{
		{
			TargetName: "GoogleNoQUIC.list",
			Sources: []string{
				"./Google.list",
			},
		},
		// 如需为其他规则集生成 NoQUIC，按以下格式追加即可：
		// {
		// 	TargetName: "AINoQUIC.list",
		// 	Sources: []string{
		// 		"./AI.list",
		// 	},
		// },
	}
	buildNoQuicRules(noQuicTasks, "./Rules")

	fmt.Println("\n✨ 全部构建任务完美收工！")
}
