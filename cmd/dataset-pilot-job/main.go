/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Command dataset-pilot-job renders one immutable pilot Job from a JSON Spec
// on stdin. The JSON output is accepted directly by kubectl apply -f -; no
// credential value is accepted by this command or included in the Job.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"trawl.cloud/trawl/internal/datasetjob"
)

func main() {
	decoder := json.NewDecoder(os.Stdin)
	decoder.DisallowUnknownFields()
	var spec datasetjob.Spec
	if err := decoder.Decode(&spec); err != nil {
		fmt.Fprintf(os.Stderr, "dataset-pilot-job: decoding spec: %v\n", err)
		os.Exit(1)
	}
	job, err := datasetjob.Render(spec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dataset-pilot-job: rendering Job: %v\n", err)
		os.Exit(1)
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(job); err != nil {
		fmt.Fprintf(os.Stderr, "dataset-pilot-job: encoding Job: %v\n", err)
		os.Exit(1)
	}
}
