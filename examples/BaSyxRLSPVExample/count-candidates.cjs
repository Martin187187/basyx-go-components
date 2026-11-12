/*******************************************************************************
* Copyright (C) 2026 the Eclipse BaSyx Authors and Fraunhofer IESE
*
* Permission is hereby granted, free of charge, to any person obtaining
* a copy of this software and associated documentation files (the
* "Software"), to deal in the Software without restriction, including
* without limitation the rights to use, copy, modify, merge, publish,
* distribute, sublicense, and/or sell copies of the Software, and to
* permit persons to whom the Software is furnished to do so, subject to
* the following conditions:
*
* The above copyright notice and this permission notice shall be
* included in all copies or substantial portions of the Software.
*
* THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
* EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
* MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
* NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
* LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
* OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
* WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
*
* SPDX-License-Identifier: MIT
******************************************************************************/

"use strict";
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const root = path.resolve(__dirname, "../..");
const base = process.argv[2] || "89f57f395740fcd0911259f75892c252904a0ab5";
const groups = [
  {
    name: "Read authorization and mask plumbing",
    condition: "All consumers migrate; retained caller projection behavior needs a replacement.",
    files: ["authorized_query.go", "fragment_filter.go", "filter_helpers.go",
      "query_filter_clone.go", "rebac_grants.go", "rebac_effective.go", "rebac_middleware.go"]
      .map(name => "internal/common/security/" + name)
  },
  {
    name: "Legacy ABAC evaluator and middleware",
    condition: "Retire the legacy policy language and migrate writes, operations and management too.",
    files: ["abac_engine.go", "abac_engine_attributes.go", "abac_engine_materialization.go",
      "abac_engine_methods.go", "abac_engine_objects.go", "attribute_resolver.go",
      "input_eval.go", "authorize.go"].map(name => "internal/common/security/" + name)
  },
  {
    name: "Legacy ReBAC SQL permission compiler",
    condition: "Database policies replace every supported resource kind and relationship.",
    files: ["internal/common/security/rebac/permissions.go"]
  }
];

function physicalLines(text) {
  return text === "" ? 0 : text.replace(/\r\n/g, "\n").replace(/\n$/, "").split("\n").length;
}

function countFiles(files, read) {
  return files.map(file => ({ file, physicalLines: physicalLines(read(file)) }));
}

function walk(directory) {
  return fs.readdirSync(path.join(root, directory), { withFileTypes: true }).flatMap(entry => {
    const file = directory + "/" + entry.name;
    return entry.isDirectory() ? walk(file) : [file];
  });
}

const measured = groups.map(group => {
  const files = countFiles(group.files, file => execFileSync("git", ["show", base + ":" + file],
    { cwd: root, encoding: "utf8", maxBuffer: 4 * 1024 * 1024 }));
  return { ...group, files, physicalLines: files.reduce((sum, file) => sum + file.physicalLines, 0) };
});
const goFiles = ["cmd/submodelrepositoryservice/database_authorization.go", ...walk("internal/submodelrepository/rlspv")]
  .filter(file => file.endsWith(".go") && !file.endsWith("_test.go"));
const newGo = countFiles(goFiles, file => fs.readFileSync(path.join(root, file), "utf8"));
const newSQL = countFiles(["database/patches/1_2_4.sql"],
  file => fs.readFileSync(path.join(root, file), "utf8"));
const entryPoint = "cmd/submodelrepositoryservice/main.go";
const entryDiff = execFileSync("git", ["diff", "--numstat", base, "--", entryPoint],
  { cwd: root, encoding: "utf8" }).trim();
process.stdout.write(JSON.stringify({
  base,
  metric: "Physical source lines, including comments and blanks; tests and generated grammar excluded.",
  interpretation: "Conditional gross candidate inventory; no legacy source is removed by this MVP. Not a net saving or feature-equivalent comparison.",
  groups: measured,
  grossCandidateLines: measured.reduce((sum, group) => sum + group.physicalLines, 0),
  newRuntimeGo: newGo,
  newRuntimeGoLines: newGo.reduce((sum, file) => sum + file.physicalLines, 0),
  existingEntryPoint: { file: entryPoint, addedLines: Number(entryDiff.split(/\s+/)[0] || 0) },
  newSQL,
}, null, 2) + "\n");
