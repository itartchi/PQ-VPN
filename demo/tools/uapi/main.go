package main

import (
	"io"
	"net"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		os.Stderr.WriteString("usage: uapi <socket-path>\n")
		os.Exit(1)
	}
	c, err := net.Dial("unix", os.Args[1])
	if err != nil {
		panic(err)
	}
	defer c.Close()
	if _, err := io.Copy(c, os.Stdin); err != nil {
		panic(err)
	}
}
