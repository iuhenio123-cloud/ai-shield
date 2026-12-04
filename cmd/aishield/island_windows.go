package main

import "aishield/internal/shield"

// На Windows пока классическое меню в трее; «островок» — только на Mac.

var islandOn bool

func useIsland() bool                       { return false }
func startIsland()                          {}
func islandAlert(string, string) bool       { return false }
func islandPush(*shield.Status, bool, bool) {}
func say(_, text string)                    { notify(text) }

// announceUpdate — на Windows: уведомление и пункт меню «Скачать обновление».
func announceUpdate(ver string) {
	notify("Вышла новая версия Щита ИИ: " + ver + ". Скачать — в меню значка.")
	if u.upd != nil {
		u.upd.SetTitle("Скачать обновление " + ver + "…")
		u.upd.Show()
	}
}
