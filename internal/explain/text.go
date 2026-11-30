// Package explain holds all of the tool's explanatory prose: the title and
// "What it is" text for each check, and the wording of every "Meaning"
// finding. Keeping it in one file means it can be reviewed and rewritten
// without touching any lookup or rule logic.
package explain

// Info is the fixed text for one check.
type Info struct {
	Title string
	About string
}

// checks maps a check ID to its text. Entries are added alongside each check.
var checks = map[string]Info{}

// For returns the text for a check ID. Unknown IDs get the ID as the title,
// so a missing entry is obvious in the output rather than silently blank.
func For(id string) Info {
	if info, ok := checks[id]; ok {
		return info
	}
	return Info{Title: id}
}
