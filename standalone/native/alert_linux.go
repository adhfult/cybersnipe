package main

import "os/exec"

func alert(text string) {
	exec.Command("/usr/bin/xmessage", "-center", text).Run()
}
