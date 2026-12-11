// bracket: checks that (), [], {} and <> nest correctly in stdin, skipping string literals
// ("..." with \ escapes) and // line comments. With -a, angle brackets are not checked.
// Prints "ok N" (N = deepest nesting) or the first error, with its line and column (1-based):
//   "L:C: unexpected X", "L:C: expected Y, found X", "L:C: unclosed X" (position of the opener),
//   "L:C: unterminated string". Exit 0 when ok, 1 on an error, 2 on bad usage.
package main

import (
	"bufio"
	"fmt"
	"os"
)

type opener struct {
	ch        byte
	line, col int
}

// @fn closerOf | in: c (opening bracket) | out: the matching closing bracket | fx: none
func closerOf(c byte) byte {
	switch c {
	case '(':
		return ')'
	case '[':
		return ']'
	case '{':
		return '}'
	}
	return '>'
}

// @fn check | in: r (reader) ; angles (whether <> count) | out: max depth and "" when balanced, else the error text | fx: reads all of r
func check(r *bufio.Reader, angles bool) (int, string) {
	var stack []opener
	line, col, depth := 1, 0, 0
	inStr, esc, comment, slash := false, false, false, false
	strLine, strCol := 0, 0
	for {
		c, err := r.ReadByte()
		if err != nil {
			break
		}
		col++
		if c == '\n' {
			if inStr {
				return depth, fmt.Sprintf("%d:%d: unterminated string", strLine, strCol)
			}
			line, col, comment, slash = line+1, 0, false, false
			continue
		}
		if comment {
			continue
		}
		if inStr {
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '/' {
			if slash {
				comment = true
				continue
			}
			slash = true
			continue
		}
		slash = false
		switch {
		case c == '"':
			inStr, strLine, strCol = true, line, col
		case c == '(' || c == '[' || c == '{' || (angles && c == '<'):
			stack = append(stack, opener{c, line, col})
			if len(stack) > depth {
				depth = len(stack)
			}
		case c == ')' || c == ']' || c == '}' || (angles && c == '>'):
			if len(stack) == 0 {
				return depth, fmt.Sprintf("%d:%d: unexpected %c", line, col, c)
			}
			top := stack[len(stack)-1]
			if closerOf(top.ch) != c {
				return depth, fmt.Sprintf("%d:%d: expected %c, found %c", line, col, closerOf(top.ch), c)
			}
			stack = stack[:len(stack)-1]
		}
	}
	if inStr {
		return depth, fmt.Sprintf("%d:%d: unterminated string", strLine, strCol)
	}
	if len(stack) > 0 {
		top := stack[len(stack)-1]
		return depth, fmt.Sprintf("%d:%d: unclosed %c", top.line, top.col, top.ch)
	}
	return depth, ""
}

// @fn main | in: os.Args (-a) ; stdin | out: exit 0 when balanced, 1 on an error, 2 on bad usage | fx: prints "ok N" or the error
func main() {
	angles := true
	for _, a := range os.Args[1:] {
		if a == "-a" {
			angles = false
		} else {
			fmt.Fprintln(os.Stderr, "usage: bracket [-a]")
			os.Exit(2)
		}
	}
	d, msg := check(bufio.NewReader(os.Stdin), angles)
	if msg != "" {
		fmt.Println(msg)
		os.Exit(1)
	}
	fmt.Printf("ok %d\n", d)
}
