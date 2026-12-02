/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */

package cli

import (
	"slices"
	"strings"

	"github.com/ryanuber/columnize"
)

// cellDelim separates the cells of a row handed to columnize. Its default
// delimiter, "|", can occur in a value: CheckAccessClientName allows it, so
// an API owner can be cert:ops|west, and columnize would split that cell in
// two and move every column after it. No cell holds the ASCII unit
// separator: a client name has no control character.
const cellDelim = "\x1f"

// formatCells lays out rows of cells as columnize.SimpleFormat lays out
// "|"-joined lines (cells trimmed, two spaces between columns, no newline
// after the last row), but takes each cell as it is: a "|" in a value stays
// in its cell.
func formatCells(rows [][]string) string {
	lines := make([]string, len(rows))
	for i, r := range rows {
		lines[i] = strings.Join(r, cellDelim)
	}
	return columnize.Format(lines, &columnize.Config{Delim: cellDelim})
}

// sortCellRows sorts rows as the "|"-joined lines they replace were sorted,
// so ordinary rows keep their order; rows that join to the same line are
// ordered by their cells.
func sortCellRows(rows [][]string) {
	slices.SortFunc(rows, func(a, b []string) int {
		if c := strings.Compare(strings.Join(a, "|"), strings.Join(b, "|")); c != 0 {
			return c
		}
		return slices.Compare(a, b)
	})
}
