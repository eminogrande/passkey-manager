// Single-operation JSON pipe. Private material never enters argv or a log.
package main

import (
	"io"
	"os"
	"pm/internal/engine"
)

func main() {
	input, err := io.ReadAll(io.LimitReader(os.Stdin, engine.MaxRequest+1))
	defer clear(input)
	if err != nil {
		input = nil
	}
	output := engine.Execute(input)
	defer clear(output)
	os.Stdout.Write(output)
	os.Stdout.WriteString("\n")
}
