package plugin

import "strings"

func legacyLoadNotificationSource(source string) string {
	return strings.NewReplacer(
		`const previousTriggeredNodes = [...rule.triggeredNodes];`, `const allowed = new Set(effectiveNodeIds(rule, nodes));
          const tested = new Set(evaluation.details.map(item => item.entityId));
          const previousTriggeredNodes = rule.triggeredNodes.filter(id => allowed.has(id));
          const stillUnknown = previousTriggeredNodes.filter(id => !tested.has(id));`,
		`rule.lastState = triggered.length > 0 ? "triggered" : "normal";
          rule.triggeredNodes = triggered;`, `rule.triggeredNodes = [...triggered, ...stillUnknown];
          rule.lastState = rule.triggeredNodes.length > 0 ? "triggered" : "normal";`,
		`wasTriggered && triggered.length === 0 && previousTriggeredNodes.length > 0`,
		`wasTriggered && rule.triggeredNodes.length === 0 && previousTriggeredNodes.length > 0`,
	).Replace(source)
}
