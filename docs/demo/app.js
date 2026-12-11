const $ = (id) => document.getElementById(id);
const profiles = { legacy: "RSA profile", pqc: "PQC verifier added" };
let report;
const node = (tag, text, cls) => { const el = document.createElement(tag); if (text !== undefined) el.textContent = text; if (cls) el.className = cls; return el; };
function renderRows() {
  const rows = report.results.filter((r) =>
    ($("algorithm").value === "all" || r.algorithm === $("algorithm").value) &&
    ($("profile").value === "all" || r.profile === $("profile").value) &&
    ($("scenario").value === "all" || ($("scenario").value === "valid" ? r.scenario === "valid" : r.scenario !== "valid")));
  $("visible").textContent = `${rows.length} of ${report.results.length} responses`;
  $("rows").replaceChildren(...rows.map((r) => {
    const row = node("tr");
    const algorithm = node("td", r.algorithm === "none" ? "No token" : r.algorithm);
    algorithm.append(node("small", profiles[r.profile]));
    const status = node("td");
    status.append(node("span", `${r.status} / ${r.expected_status}`, `badge ${!r.passed ? "failed" : r.status === 200 ? "accepted" : "rejected"}`));
    row.append(node("td", r.scenario.replaceAll("_", " ")), algorithm, status, node("td", r.reason));
    return row;
  }));
}
fetch("results.json").then((r) => { if (!r.ok) throw Error("Recorded run unavailable"); return r.json(); }).then((data) => {
  if (data.recorded !== true || !Array.isArray(data.results) || data.results.length !== data.summary.total) throw Error("Invalid recorded run");
  report = data;
  $("total").textContent = `${data.summary.passed} / ${data.summary.total}`;
  $("recorded").textContent = `Recorded ${new Date(data.recorded_at * 1000).toISOString().replace("T", " ").replace(".000Z", " UTC")}. These are saved local HTTP responses, not a live execution in your browser.`;
  $("matrix").replaceChildren(...["RS256", "ML-DSA-65"].map((algorithm) => {
    const row = node("tr"); row.append(node("td", algorithm));
    for (const profile of ["legacy", "pqc"]) {
      const r = data.results.find((r) => r.algorithm === algorithm && r.profile === profile && r.scenario === "valid");
      const cell = node("td");
      cell.append(node("span", `${r.status} ${r.status === 200 ? "Accepted" : "Rejected"}`, `badge ${r.status === 200 ? "accepted" : "rejected"}`));
      cell.append(node("small", r.reason)); row.append(cell);
    }
    return row;
  }));
  $("versions").replaceChildren(...Object.entries(data.versions).map(([key,value])=>node("span",`${key.replaceAll("_", " ")}: ${value}`)));
  renderRows();
  for (const id of ["algorithm", "profile", "scenario"]) $(id).addEventListener("change", renderRows);
}).catch((error) => { $("recorded").textContent = `Could not load the recorded run: ${error.message}. Open the GitHub repository for reproducible instructions.`; });
