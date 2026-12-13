//go:build !unix

package history

// pidAlive cannot be answered portably here; callers fall back to lock age.
func pidAlive(int) (alive, known bool) { return false, false }
