// Package explain holds all of the tool's explanatory prose: the title and
// "What it is" text for each check, and the wording of every "Meaning"
// finding. Keeping it in one file means it can be reviewed and rewritten
// without touching any lookup or rule logic.
package explain

import (
	"fmt"
	"strings"
)

// Info is the fixed text for one check.
type Info struct {
	Title string
	About string
}

// checks maps a check ID to its text. Entries are added alongside each check.
var checks = map[string]Info{
	"ns": {
		Title: "Nameservers (NS)",
		About: "The servers that hold the domain's official DNS records. Every lookup of the domain is answered by one of them, so if they all stop responding, the domain stops working. Running them on separate networks, or with separate organisations, means one outage can't take them all down.",
	},
}

// For returns the text for a check ID. Unknown IDs get the ID as the title,
// so a missing entry is obvious in the output rather than silently blank.
func For(id string) Info {
	if info, ok := checks[id]; ok {
		return info
	}
	return Info{Title: id}
}

// Nameservers (ns)

const NSNoDomain = "the domain doesn't exist (NXDOMAIN)"

const NSNoneFound = "no nameservers found for the domain or its parents"

const NSSingle = "Only one nameserver is listed. If it stops answering, the domain stops working. RFC 2182 recommends at least two, on separate networks."

// NSOneOperator is used when every nameserver belongs to the same organisation.
func NSOneOperator(operator string) string {
	return fmt.Sprintf("All the nameservers appear to be run by %s. Having several servers protects against one failing, but an outage or attack affecting %s could take them all down together.", operator, operator)
}

// NSManyOperators is used when the nameservers are spread across organisations.
func NSManyOperators(operators []string) string {
	return fmt.Sprintf("The nameservers appear to be run by %d separate organisations (%s), so DNS should keep answering if one of them has an outage.", len(operators), strings.Join(operators, ", "))
}

// NSParentZone is used when the domain itself has no NS records, so the
// lookup moved up to the zone that does.
func NSParentZone(domain, zone string) string {
	return fmt.Sprintf("%s doesn't have its own nameservers; it's part of the %s zone, so these are %s's nameservers.", domain, zone, zone)
}
