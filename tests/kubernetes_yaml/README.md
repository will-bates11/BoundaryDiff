# Recorded Kubernetes readings

`readings.tsv` records how Kubernetes reads a YAML value, so that the manifest
loader can be checked against it without a Go toolchain. Each line is a
one-line YAML document, a tab, and the JSON that `YAMLToJSON` of
`sigs.k8s.io/yaml` v1.4.0 converts it to. That is the library `kubectl` and
the API server use to turn a manifest into JSON.

The documents cover booleans, null, integers in every base, decimals with and
without an exponent, values that only resemble a number, dates, numbers in
base 60, explicit tags, and mapping keys.

Three kinds of document are left out:

- One that Kubernetes rejects, such as a number that is not finite or a value
  that does not fit its tag.
- A value tagged `!!timestamp` or `!!binary`, which the loader reads as PyYAML
  does.
- A key that is a fraction of a million or more, which Kubernetes writes with
  an exponent.

To record the file again, convert each document with this program and write
the documents and the output side by side:

```go
package main

import (
	"bufio"
	"fmt"
	"os"

	"sigs.k8s.io/yaml"
)

func main() {
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		converted, err := yaml.YAMLToJSON([]byte(scanner.Text()))
		if err != nil {
			fmt.Println("ERROR")
			continue
		}
		fmt.Println(string(converted))
	}
}
```
