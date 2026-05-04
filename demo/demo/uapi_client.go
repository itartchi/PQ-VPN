package main
import (
	"fmt"
	"net"
	"os"
)
func main() {
	c, err := net.Dial("unix", os.Args[1])
	if err != nil { panic(err) }
	defer c.Close()
	fmt.Fprint(c, os.Args[2])
}
