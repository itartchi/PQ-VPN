package main

import (
	"fmt"
	"strings"

	"github.com/cloudflare/circl/pke/kyber/kyber768"
)

func main() {
	r := strings.NewReader("femtanyl")
	pk, sk, err := kyber768.GenerateKey(r)

	if err != nil {
		fmt.Println("ello! your public key is: ", pk)
		fmt.Println("ello! your private key is: ", sk)
	}
}
