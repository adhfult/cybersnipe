package main

import "os/exec"

func alert(text string) {
	exec.Command("/usr/bin/osascript", "-e", "on run argv\ndisplay alert \"CyberSnipe\" message (item 1 of argv)\nend run", text).Run()
}
