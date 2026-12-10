// Diverse bench 10 (Go): checks card-like numbers with the Luhn rule and groups them by prefix.
// Held out: never used in tests/ or to write a rule, a note or a prompt.
package main

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strings"
)

type tally struct {
	valid, invalid int
}

// digits only (spaces and dashes are dropped); ok is false for any other character or under 12 digits
//
//go:noinline
func clean(s string) (digits []byte, ok bool) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digits = append(digits, c-'0')
		case c == ' ' || c == '-':
		default:
			return nil, false
		}
	}
	return digits, len(digits) >= 12
}

// every second digit from the right is doubled, and 9 is subtracted when the double passes 9
//
//go:noinline
func luhn(d []byte) bool {
	sum := 0
	double := false
	for i := len(d) - 1; i >= 0; i-- {
		v := int(d[i])
		if double {
			v *= 2
			if v > 9 {
				v -= 9
			}
		}
		sum += v
		double = !double
	}
	return sum%10 == 0
}

//go:noinline
func brand(d []byte) string {
	switch {
	case d[0] == 4:
		return "v"
	case d[0] == 5 && d[1] >= 1 && d[1] <= 5:
		return "m"
	case d[0] == 3 && (d[1] == 4 || d[1] == 7):
		return "a"
	}
	return "other"
}

func main() {
	byBrand := map[string]*tally{}
	rejected := 0
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		d, ok := clean(line)
		if !ok {
			rejected++
			continue
		}
		t := byBrand[brand(d)]
		if t == nil {
			t = &tally{}
			byBrand[brand(d)] = t
		}
		if luhn(d) {
			t.valid++
		} else {
			t.invalid++
		}
	}
	names := make([]string, 0, len(byBrand))
	for k := range byBrand {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		fmt.Printf("%s valid=%d invalid=%d\n", k, byBrand[k].valid, byBrand[k].invalid)
	}
	fmt.Printf("rejected=%d\n", rejected)
	if rejected > 0 {
		os.Exit(1)
	}
}
