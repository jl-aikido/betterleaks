package assignment

import (
	"math"
	"regexp/syntax"
)

// runeBounds returns conservative length bounds, with MaxInt as the maximum
// for unbounded matches. Count runes so Unicode case folds cannot alter lengths.
func runeBounds(re *syntax.Regexp) (shortest, longest int) {
	switch re.Op {
	case syntax.OpLiteral:
		return len(re.Rune), len(re.Rune)
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return 1, 1
	case syntax.OpCapture:
		return runeBounds(re.Sub[0])
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			lo, hi := runeBounds(sub)
			shortest += min(lo, math.MaxInt-shortest)
			longest += min(hi, math.MaxInt-longest)
		}
		return shortest, longest
	case syntax.OpAlternate:
		shortest = math.MaxInt
		for _, sub := range re.Sub {
			lo, hi := runeBounds(sub)
			shortest = min(shortest, lo)
			longest = max(longest, hi)
		}
		return shortest, longest
	case syntax.OpQuest:
		_, hi := runeBounds(re.Sub[0])
		return 0, hi
	case syntax.OpRepeat:
		lo, hi := runeBounds(re.Sub[0])
		if re.Max < 0 {
			return repeatLength(lo, re.Min), math.MaxInt
		}
		return repeatLength(lo, re.Min), repeatLength(hi, re.Max)
	case syntax.OpStar:
		return 0, math.MaxInt
	case syntax.OpPlus:
		lo, _ := runeBounds(re.Sub[0])
		return lo, math.MaxInt
	default: // Empty matches, anchors, and impossible matches do not consume text.
		return 0, 0
	}
}

func repeatLength(length, count int) int {
	if count == 0 {
		return 0
	}
	if length > math.MaxInt/count {
		return math.MaxInt
	}
	return length * count
}
