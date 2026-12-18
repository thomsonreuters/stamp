// Copyright 2026 Thomson Reuters
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package pipeline

// Importing the s3 destination registers it as "s3". It lives in its own file
// so the AWS SDK it brings in can be made optional with a build constraint
// here, without touching the rest of the pipeline.
import _ "github.com/thomsonreuters/stamp/pkg/destination/s3" // Register s3 destination
