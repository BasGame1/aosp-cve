package main

// Modified JSONL parser by https://jsonltools.com/jsonl-parser to work with C

/*
#include <stdlib.h>
*/
import "C"

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"unsafe"
)

type Record map[string]interface{}

func parseJSONL(filename string) ([]Record, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var records []Record
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	lineNumber := 0

	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())

		if line == "" {
			continue
		}

		var record Record
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			fmt.Printf("Error parsing line %d: %v\n", lineNumber, err)
			continue
		}

		records = append(records, record)
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return records, nil
}

//export parser
func parser(text *C.char) *C.char {
	if text == nil {
		return nil
	}

	records, err := parseJSONL(C.GoString(text))
	if err != nil {
		return nil
	}

	var b strings.Builder
	for i, record := range records {
		fmt.Fprintf(&b, "line %d [ok] %+v\n", i+1, record)
	}
	return C.CString(b.String())
}

//export free_c_string
func free_c_string(s *C.char) {
	if s != nil {
		C.free(unsafe.Pointer(s))
	}
}

func main() {}
