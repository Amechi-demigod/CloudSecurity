package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// A server older than this agent can reject a check-in with 422
// "extra_forbidden" because the agent sends a field the server does not know
// yet. Only fields added to the check-in after the first release are optional
// for every server, so only these may be dropped to get the report through.
// Identity and auth (hostname, os_family, machine id, the bearer secret, the
// device document itself, posture, software) are never in this list.
// Paths use "[]" for list indexes; an entry covers everything below it.
var optionalCheckinFields = []string{
	"device.classification",
	"device.directory_join",
	"device.timezone",
	"services",
	"software[].ecosystem",
	"software[].source_name",
	"software[].source_version",
}

// validationItem is one entry of FastAPI's 422 "detail" list.
type validationItem struct {
	Loc  []any  `json:"loc"`
	Type string `json:"type"`
}

// ExtraForbiddenFields returns the body field paths (e.g. "device.classification")
// a 422 response rejected as "extra_forbidden"; nil when err is anything else.
func ExtraForbiddenFields(err error) []string {
	var he *HTTPError
	if !errors.As(err, &he) || he.Status != http.StatusUnprocessableEntity {
		return nil
	}
	var items []validationItem
	if json.Unmarshal([]byte(he.Detail), &items) != nil {
		return nil
	}
	var out []string
	for _, it := range items {
		if it.Type != "extra_forbidden" || len(it.Loc) < 2 || it.Loc[0] != "body" {
			continue
		}
		var b strings.Builder
		for _, part := range it.Loc[1:] {
			switch v := part.(type) {
			case string:
				if b.Len() > 0 {
					b.WriteByte('.')
				}
				b.WriteString(v)
			case float64: // JSON number: a list index
				b.WriteString("[]")
			default:
				b.Reset()
			}
		}
		if b.Len() > 0 {
			out = append(out, b.String())
		}
	}
	return out
}

// Strippable reports whether path is an optional (added-later) check-in field.
func Strippable(path string) bool {
	for _, f := range optionalCheckinFields {
		if path == f || strings.HasPrefix(path, f+".") || strings.HasPrefix(path, f+"[]") {
			return true
		}
	}
	return false
}

// StripFields removes the dotted paths from the JSON document body and
// returns the new document plus the paths that were actually removed.
// Paths are the ones ExtraForbiddenFields returns ("[]" matches every list item).
func StripFields(body []byte, paths []string) ([]byte, []string, error) {
	var doc any
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, nil, err
	}
	var removed []string
	for _, p := range paths {
		if !Strippable(p) {
			continue
		}
		if deletePath(doc, splitPath(p)) {
			removed = append(removed, p)
		}
	}
	out, err := json.Marshal(doc)
	return out, removed, err
}

func splitPath(p string) []string {
	var parts []string
	for _, seg := range strings.Split(p, ".") {
		for strings.HasSuffix(seg, "[]") {
			seg = strings.TrimSuffix(seg, "[]")
			parts = append(parts, seg, "[]")
			seg = ""
		}
		if seg != "" {
			parts = append(parts, seg)
		}
	}
	return parts
}

func deletePath(node any, parts []string) bool {
	if len(parts) == 0 {
		return false
	}
	if parts[0] == "[]" {
		list, ok := node.([]any)
		if !ok {
			return false
		}
		found := false
		for _, item := range list {
			if deletePath(item, parts[1:]) {
				found = true
			}
		}
		return found
	}
	m, ok := node.(map[string]any)
	if !ok {
		return false
	}
	if len(parts) == 1 {
		if _, present := m[parts[0]]; !present {
			return false
		}
		delete(m, parts[0])
		return true
	}
	child, ok := m[parts[0]]
	if !ok {
		return false
	}
	return deletePath(child, parts[1:])
}

// StrippedNote is the WARN text for a check-in that had to drop fields.
func StrippedNote(fields []string) string {
	return fmt.Sprintf("server is older than this agent; sent check-in without fields %s. Upgrade the server.",
		strings.Join(fields, ", "))
}
