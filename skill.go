package nabdbrowse

import _ "embed"

//go:embed skills/nabd-browse/SKILL.md
var embeddedSkillMarkdown string

// SkillMarkdown returns the single-source embedded skill guide from
// skills/nabd-browse/SKILL.md.
func SkillMarkdown() string {
	return embeddedSkillMarkdown
}
