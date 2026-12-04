package main

import "aishield/internal/shield"

// На Windows пока классическое меню в трее; «островок» — только на Mac.

var islandOn bool

func useIsland() bool                       { return false }
func startIsland()                          {}
func islandAlert(string, string) bool       { return false }
func islandPush(*shield.Status, bool, bool) {}
func say(_, text string)                    { notify(text) }
