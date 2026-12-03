package plugin

import (
	"errors"
	"slices"
	"strings"

	"github.com/komari-monitor/komari/database/clients"
)

const legacyRegionPlugin = "override-location"
const legacyRegionZIP = "fa893d862d486b7eeef1b15bc7d2034e4c53c8b6df1b44e8e32480ac095b0660"
const legacyRegionEntry = "d6308d120b7021566df96533d399e7b8bd14f4e3113eef80cfca4e60a1d92839"

type legacyRegionRules struct {
	byUUID bool
	codes  map[string]string
	names  []string
}

func init() {
	clients.SetDisplayRegionProjection(func(uuid, name string) string {
		inst := global.instanceFor(legacyRegionPlugin)
		if inst == nil {
			return ""
		}
		rules := inst.legacyRegions.Load()
		if rules == nil {
			return ""
		}
		if rules.byUUID {
			return rules.codes[uuid]
		}
		if code := rules.codes[name]; code != "" {
			return code
		}
		for _, key := range rules.names {
			if strings.Contains(name, key) {
				return rules.codes[key]
			}
		}
		return ""
	})
}

func compileLegacyRegionRules(values map[string]any) (*legacyRegionRules, error) {
	mode, _ := values["match_mode"].(string)
	text, _ := values["rules_text"].(string)
	if len(text) > 64<<10 {
		return nil, errors.New("region override rules exceed 64 KiB")
	}
	rules := &legacyRegionRules{byUUID: mode == "uuid" || mode == "按 UUID 匹配", codes: map[string]string{}}
	for line := range strings.SplitSeq(text, "\n") {
		separator := strings.LastIndexByte(line, '=')
		if separator <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:separator])
		code := strings.ToUpper(strings.TrimSpace(line[separator+1:]))
		if key == "" || len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
			continue
		}
		if !rules.byUUID && rules.codes[key] == "" {
			rules.names = append(rules.names, key)
		}
		rules.codes[key] = code
	}
	slices.SortStableFunc(rules.names, func(a, b string) int { return len(b) - len(a) })
	return rules, nil
}

func (inst *Instance) prepareLegacyRegionProjection(script []byte, digest string) error {
	if digest != legacyRegionZIP || receiptDigest(inst.info.Short) != digest || scriptSHA256(script) != legacyRegionEntry {
		return errors.New("region override package does not match the audited release")
	}
	values, err := GetConfiguration(inst.info.Short)
	if err != nil {
		return err
	}
	rules, err := compileLegacyRegionRules(values)
	if err != nil {
		return err
	}
	inst.legacyRegions.Store(rules)
	return nil
}
