package main

import "golang.org/x/sys/windows/registry"

// tzName — часовой пояс Windows (имя из реестра, например «Russian Standard Time»).
func tzName() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, _ := k.GetStringValue("TimeZoneKeyName")
	return v
}
