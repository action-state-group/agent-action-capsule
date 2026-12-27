// SPDX-License-Identifier: BSD-3-Clause
package canonical

// MaxNestingDepth is the deepest nesting of objects and arrays a reader or
// verifier accepts: 128 levels ("[]" is one level, "[[]]" two). Python,
// TypeScript and Rust refuse the same documents (vectors/json-nesting/), so
// one value never reads differently across implementations. It also keeps
// every recursive walk far from the goroutine stack limit, whose overflow is
// fatal rather than a recoverable panic.
const MaxNestingDepth = 128

// TooDeep reports whether value nests objects or arrays more than
// MaxNestingDepth levels deep; a value that contains itself is infinitely
// deep. Recursion stops at MaxNestingDepth + 1 frames, so a cycle or deeply
// nested input cannot exhaust the stack and checks allocate no heap memory.
func TooDeep(value interface{}) bool {
	return tooDeep(value, 0)
}

func tooDeep(value interface{}, depth int) bool {
	switch node := value.(type) {
	case map[string]interface{}:
		if depth >= MaxNestingDepth {
			return true
		}
		for _, m := range node {
			if tooDeep(m, depth+1) {
				return true
			}
		}
	case []interface{}:
		if depth >= MaxNestingDepth {
			return true
		}
		for _, m := range node {
			if tooDeep(m, depth+1) {
				return true
			}
		}
	}
	return false
}
