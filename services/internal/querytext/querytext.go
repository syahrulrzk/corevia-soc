// Package querytext menerjemahkan query teks yang ditulis user/AI/aturan ke sintaks
// OpenSearch simple_query_string. Di simple_query_string operatornya |, + dan -; kata
// "OR"/"AND"/"NOT" dianggap kata biasa, sehingga `"a" OR "b"` dengan default_operator=and
// malah mewajibkan kata "OR" ada di log (hasil selalu kosong).
package querytext

import "strings"

// Simple mengganti OR/AND/NOT (huruf besar, kata utuh, di luar tanda kutip) dengan |, +, -.
func Simple(q string) string {
	var out strings.Builder
	inQuote := false
	tokens := tokenize(q)
	for i, t := range tokens {
		if t == `"` {
			inQuote = !inQuote
			out.WriteString(t)
			continue
		}
		if !inQuote {
			switch t {
			case "OR":
				out.WriteString("|")
				continue
			case "AND":
				out.WriteString("+")
				continue
			case "NOT":
				// "NOT x" -> "-x": buang spasi setelahnya.
				if i+2 < len(tokens) && strings.TrimSpace(tokens[i+1]) == "" {
					out.WriteString("-")
					tokens[i+1] = ""
					continue
				}
			}
		}
		out.WriteString(t)
	}
	return out.String()
}

// tokenize memecah menjadi kata, spasi, dan tanda kutip (tanda kurung tetap menempel di kata).
func tokenize(q string) []string {
	var toks []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for _, r := range q {
		switch {
		case r == '"':
			flush()
			toks = append(toks, `"`)
		case r == ' ' || r == '\t' || r == '\n':
			flush()
			toks = append(toks, string(r))
		case r == '(' || r == ')':
			flush()
			toks = append(toks, string(r))
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return toks
}
