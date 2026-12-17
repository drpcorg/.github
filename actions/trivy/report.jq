# Turns a Trivy JSON report into the Markdown for the job summary and the
# pull request comment. Arguments: $key, $title, $severity, $gate,
# $ignorefile, $ignore_errors, $policy, $max.

def esc: tostring | gsub("[|]"; "\\|") | gsub("[\r\n]+"; " ");
def rank: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}[.sev] // 4;
def link: if .url != "" then "[\(.id)](\(.url))" else .id end;
def row: "| \(.sev) | \(link) | `\(.pkg | esc)` | \(.inst | esc) | \(.fix | esc) | \(.target | esc) |";
def table($rows):
  ["| Severity | Vulnerability | Package | Installed | Fixed in | Target |",
   "| --- | --- | --- | --- | --- | --- |"]
  + ($rows | sort_by(rank, .id) | .[:$max] | map(row))
  + (if ($rows | length) > $max
     then ["", "_… and \(($rows | length) - $max) more in the JSON report (run artifact)._"]
     else [] end);

[.Results[]? | .Target as $t | .Vulnerabilities[]?
  | {sev: .Severity, id: .VulnerabilityID, url: (.PrimaryURL // ""), pkg: .PkgName,
     inst: (.InstalledVersion // ""), fix: (.FixedVersion // ""), target: $t}]
| unique_by([.id, .pkg, .inst, .target])
| map(select(.fix != "")) as $fixable
| map(select(.fix == "")) as $unfixed
| ($fixable | length) as $nfix
| ["<!-- trivy:\($key) -->",
   "### Trivy: \($title | esc)",
   "",
   (if $nfix == 0 then "✅ No fixable \($severity) findings."
    elif $gate == "true" then "❌ **\($nfix) fixable \($severity) finding(s)** fail this check."
    else "⚠️ **\($nfix) fixable \($severity) finding(s)**, report only." end)
   + (if ($unfixed | length) > 0
      then " \($unfixed | length) more have no fix yet and do not fail it."
      else "" end),
   ""]
  + (if $ignore_errors == "true"
     then ["❌ `\($ignorefile)` has entries without a valid `exp:` date, see the annotations.", ""]
     else [] end)
  + (if $nfix > 0 then table($fixable) + [""] else [] end)
  + (if ($unfixed | length) > 0
     then ["<details><summary>\($unfixed | length) without a fix</summary>", ""]
          + table($unfixed) + ["", "</details>", ""]
     else [] end)
  + (if $nfix > 0
     then ["Upgrade the package or the base image. If you cannot yet, add the ID to `\($ignorefile)` with a reason and `exp:YYYY-MM-DD`, at most 90 days ahead ([policy](\($policy)))."]
     else [] end)
| .[]
