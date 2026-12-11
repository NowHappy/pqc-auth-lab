const $ = (id) => document.getElementById(id);
let report = null;
let interopReport = null;
const interopProfiles = { legacy: "RSA profile", pqc: "PQC opt-in profile" };
const interopScenarios = {
  valid: "Valid signed token",
  signature_tamper: "Signature tampering",
  payload_tamper: "Payload tampering",
  expired: "Expired token",
  wrong_issuer: "Wrong issuer",
  wrong_audience: "Wrong audience",
  future_issued_at: "Future issued-at",
  future_not_before: "Not yet valid",
  wrong_key: "Signed with a different key",
  none_algorithm: "Unsigned algorithm",
  wrong_kid: "Wrong key ID",
  unknown_critical_header: "Unknown critical header",
  missing_expiry: "Missing expiry",
  missing_token: "Missing bearer token",
};
const fmt = (n) => (typeof n === "number" ? n.toFixed(2) : "—");
const checkNames = {
  valid_signature_and_claims: "Valid signature and required claims",
  signature_tamper_rejected: "Reject altered signature",
  payload_tamper_rejected: "Reject altered payload",
  expired_token_rejected: "Reject expired token",
  wrong_issuer_rejected: "Reject wrong issuer",
  wrong_audience_rejected: "Reject wrong audience",
  future_issued_at_rejected: "Reject future issued-at",
  unsupported_algorithm_rejected: "Reject unsupported algorithm",
  none_algorithm_rejected: "Reject unsigned algorithm",
  classical_only_client_policy: "Classical-only verifier policy",
};
function el(tag, text, cls) {
  const n = document.createElement(tag);
  if (text !== undefined) n.textContent = text;
  if (cls) n.className = cls;
  return n;
}
function fail(parent, error) {
  parent.replaceChildren(el("div", error, "module-error"));
}
function tableMessage(id, columns, message, cls = "muted") {
  const row = el("tr");
  const cell = el("td", message, cls);
  cell.colSpan = columns;
  row.append(cell);
  $(id).replaceChildren(row);
}
function downloadJson(data, filename) {
  const url = URL.createObjectURL(
    new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }),
  );
  const link = el("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function interopFailure(message) {
  $("interop-status").textContent = "Experiment could not complete. " + message;
  $("interop-count").textContent = "HTTP checks incomplete";
  $("interop-count").className = "pill failure";
  tableMessage("interop-matrix", 3, "No HTTP response was confirmed.", "failure");
  tableMessage("interop-results", 4, message, "failure");
  fail(
    $("interop-insight"),
    "Check the Spring setup instructions and try again.",
  );
}
function renderInterop(data) {
  interopReport = data;
  $("interop-download").disabled = false;
  const results = Array.isArray(data.results) ? data.results : [];
  if ((data.error || data.available === false) && !results.length) {
    interopFailure(data.error || "The Spring runtime is unavailable.");
    return;
  }
  if (!results.length) {
    interopFailure("No actual HTTP results were returned.");
    return;
  }
  const matrix = [];
  let matrixComplete = true;
  for (const algorithm of ["RS256", "ML-DSA-65"]) {
    const row = el("tr");
    const name = el("td", algorithm);
    name.append(
      el("small", algorithm === "RS256" ? "Classical RSA signature" : "Post-quantum signature"),
    );
    row.append(name);
    for (const profile of ["legacy", "pqc"]) {
      const result = results.find(
        (r) =>
          r.algorithm === algorithm &&
          r.profile === profile &&
          r.scenario === "valid",
      );
      const cell = el("td");
      if (!result || !Number.isInteger(result.status)) {
        cell.append(el("span", "No result", "badge failure"));
        matrixComplete = false;
      } else {
        const accepted = result.status === 200;
        const expected =
          result.passed === true && result.status === result.expected_status;
        cell.append(
          el(
            "span",
            `${result.status} ${accepted ? "Accepted" : result.status === 401 ? "Rejected" : "Unexpected response"}`,
            "http-verdict " +
              (!expected ? "failure" : accepted ? "success" : "amber"),
          ),
        );
        cell.append(
          el(
            "small",
            !expected
              ? "Unexpected outcome"
              : accepted
                ? "Signature and claims verified"
                : "Not accepted by this profile",
          ),
        );
      }
      row.append(cell);
    }
    matrix.push(row);
  }
  $("interop-matrix").replaceChildren(...matrix);
  const passed = results.filter(
    (r) => r.passed === true && r.status === r.expected_status,
  ).length;
  const complete =
    data.summary?.total === results.length && data.summary?.passed === passed;
  const allPassed =
    !data.error &&
    data.available === true &&
    complete &&
    matrixComplete &&
    passed === results.length;
  $("interop-count").textContent =
    `${passed} / ${results.length} matched outcomes`;
  $("interop-count").className = "pill " + (allPassed ? "success" : "failure");
  const versions = data.versions || {};
  $("interop-versions").replaceChildren(
    ...[
      ["Spring Boot", versions.spring_boot],
      ["Spring Security", versions.spring_security],
      ["Nimbus", versions.nimbus],
      ["Java", versions.java],
    ].map(([name, value]) => {
      const item = el("span", undefined, "version-item");
      item.append(
        el("small", name),
        el(
          "b",
          typeof value === "string" || typeof value === "number"
            ? String(value)
            : "Not reported",
        ),
      );
      return item;
    }),
  );
  const legacyPqc = results.find(
    (r) =>
      r.algorithm === "ML-DSA-65" &&
      r.profile === "legacy" &&
      r.scenario === "valid",
  );
  const enabledPqc = results.find(
    (r) =>
      r.algorithm === "ML-DSA-65" &&
      r.profile === "pqc" &&
      r.scenario === "valid",
  );
  const insight =
    allPassed && legacyPqc?.status === 401 && enabledPqc?.status === 200
      ? "The same valid ML-DSA token was rejected by the RSA profile and accepted by the API with PQC verification added. The signature format and receiving verifier must migrate together."
      : "Some outcomes were unexpected or incomplete. Inspect the actual HTTP responses for each scenario below.";
  $("interop-insight").replaceChildren(
    el("span", allPassed ? "↗" : "!", "insight-icon"),
    el("p", insight),
  );
  $("interop-results").replaceChildren(
    ...results.map((result) => {
      const row = el("tr");
      const scenario = el(
        "td",
        interopScenarios[result.scenario] || result.scenario || result.id,
      );
      if (result.reason) scenario.append(el("small", String(result.reason)));
      const profile = el(
        "td",
        result.algorithm === "none" ? "No token" : result.algorithm,
      );
      profile.append(
        el("small", interopProfiles[result.profile] || result.profile),
      );
      const outcome = el(
        "td",
        `${result.status ?? "—"} / ${result.expected_status ?? "—"}`,
      );
      const check = el("td");
      const expected =
        result.passed === true && result.status === result.expected_status;
      check.append(
        el(
          "span",
          expected ? "matched outcomes" : "Unexpected",
          "badge " + (expected ? "success" : "failure"),
        ),
      );
      row.append(scenario, profile, outcome, check);
      return row;
    }),
  );
  $("interop-status").textContent = allPassed
    ? "Spring comparison complete. Every actual API response matched its expected outcome."
    : "Spring comparison has incomplete or unexpected outcomes. " +
      (data.error || "Inspect the detailed results.");
}
$("interop-run").onclick = async () => {
  const button = $("interop-run");
  button.disabled = true;
  $("run").disabled = true;
  button.textContent = "Testing Spring APIs…";
  interopReport = null;
  $("interop-download").disabled = true;
  $("interop-count").className = "pill";
  $("interop-count").textContent = "Running HTTP checks";
  $("interop-status").textContent =
    "Generating ephemeral keys → Starting Spring → Calling protected APIs. Please wait.";
  tableMessage("interop-matrix", 3, "Waiting for actual API responses.");
  tableMessage("interop-results", 4, "Running actual HTTP checks.");
  $("interop-insight").replaceChildren(
    el("p", "Collecting results for this run."),
  );
  $("interop-versions").replaceChildren(el("span", "Checking runtime versions"));
  try {
    const response = await fetch("/api/interop", {
      method: "POST",
      headers: { "X-PQC-Lab": "local" },
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "HTTP " + response.status);
    renderInterop(data);
  } catch (error) {
    interopFailure(error.message);
  } finally {
    button.disabled = false;
    $("run").disabled = false;
    button.textContent = "Run Spring comparison again ↗";
  }
};
$("interop-download").onclick = () => {
  if (interopReport)
    downloadJson(
      interopReport,
      "pqc-spring-compatibility-" + Date.now() + ".json",
    );
};
function showToken() {
  const a = report?.tokens?.algorithms?.find(
    (a) => a.algorithm === $("algorithm").value,
  );
  $("jwt").value = a?.sample_token || "";
  $("claims").textContent = JSON.stringify(a?.claims || {}, null, 2);
}
function render(data) {
  report = data;
  const tls = data.tls || {},
    tokens = data.tokens || {};
  if (tls.error) fail($("tls-cards"), tls.error);
  else {
    $("tls-cards").replaceChildren(
      ...(tls.cases || []).map((c) => {
        const a = el(
          "article",
          undefined,
          "card" + (c.id === "hybrid" ? " accent" : ""),
        );
        const top = el("div", undefined, "card-top");
        top.append(
          el(
            "span",
            c.id === "hybrid" ? "HYBRID PQC" : "CLASSICAL",
            "tag" + (c.id === "hybrid" ? " green" : ""),
          ),
          el(
            "span",
            c.request_round_trip_verified ? "Round trip verified ✓" : "Round trip failed",
            "muted",
          ),
        );
        a.append(
          top,
          el("h3", c.negotiated_group),
          el("p", `${c.protocol} · ${c.cipher_suite}`),
        );
        const m = el("div", fmt(c.handshake_ms) + " ", "metric");
        m.append(el("small", "ms"));
        a.append(m, el("span", "Client handshake measurement", "muted"));
        const facts = el("div", undefined, "facts");
        facts.append(
          el(
            "div",
            `Client sent ${c.client_handshake_bytes_sent} B / received ${c.client_handshake_bytes_received} B`,
          ),
          el("div", "Actual TCP connection · Certificate validation enabled"),
        );
        a.append(facts);
        return a;
      }),
    );
    const cert = $("cert").querySelector("p");
    cert.textContent = `${tls.certificate_algorithm}. ${tls.certificate_validation}. Certificate signatures remain classical.`;
  }
  $("token-rows").replaceChildren();
  if (tokens.error) {
    const row = el("tr"),
      cell = el("td", tokens.error);
    cell.colSpan = 6;
    cell.className = "failure";
    row.append(cell);
    $("token-rows").append(row);
  } else {
    for (const a of tokens.algorithms || []) {
      const row = el("tr");
      row.append(el("td", a.algorithm));
      if (!a.available) {
        const cell = el("td", a.error || "Unavailable");
        cell.colSpan = 5;
        cell.className = "failure";
        row.append(cell);
      } else {
        row.append(
          el("td", `${a.jwt_bytes.toLocaleString()} B`),
          el("td", `${a.signature_bytes.toLocaleString()} B`),
          el("td", fmt(a.sign_ms) + " ms"),
          el("td", fmt(a.verify_ms) + " ms"),
        );
        const cell = el("td");
        const ok =
          (a.checks || []).length > 0 && a.checks.every((c) => c.passed);
        cell.append(
          el(
            "span",
            ok ? "Checks passed" : "Checks failed",
            "badge " + (ok ? "success" : "failure"),
          ),
        );
        row.append(cell);
      }
      $("token-rows").append(row);
    }
  }
  const available = (tokens.algorithms || []).filter((a) => a.available);
  $("algorithm").replaceChildren(
    ...available.map((a) => {
      const o = el("option", a.algorithm);
      o.value = a.algorithm;
      return o;
    }),
  );
  $("algorithm").disabled = !available.length;
  $("copy").disabled = !available.length;
  showToken();
  const checks = [
    ...(tls.negative_tests || []).map((c) => ({
      ...c,
      name:
        "TLS · " +
        ({
          no_shared_group: "No shared key exchange group",
          hostname_mismatch: "Certificate hostname mismatch",
        }[c.id] || c.id),
      detail: c.error || c.detail,
    })),
    ...(tokens.algorithms || []).flatMap((a) =>
      (a.checks || []).map((c) => ({
        ...c,
        name: a.algorithm + " · " + (checkNames[c.name] || c.name),
      })),
    ),
  ];
  $("check-list").replaceChildren(
    ...checks.map((c) => {
      const row = el("div", undefined, "check");
      row.append(
        el(
          "span",
          c.passed ? "✓" : "!",
          "check-icon" + (c.passed ? "" : " failed"),
        ),
      );
      const content = el("div");
      content.append(el("strong", c.name), el("small", c.detail));
      row.append(
        content,
        el(
          "span",
          c.passed ? "matched outcomes" : "Failed",
          "badge " + (c.passed ? "success" : "failure"),
        ),
      );
      return row;
    }),
  );
  if (!checks.length)
    $("check-list").append(
      el("p", "Checks could not complete. Inspect the errors above.", "muted"),
    );
  const passed = checks.filter((c) => c.passed).length;
  $("check-count").textContent = `${passed} / ${checks.length} checks`;
  const ok =
    !tls.error &&
    !tokens.error &&
    tls.cases?.length === 2 &&
    tls.cases.every((c) => c.request_round_trip_verified) &&
    available.length === 2 &&
    checks.length > 0 &&
    passed === checks.length;
  $("status").textContent =
    (ok ? "Experiment complete. " : "Some checks did not complete. ") +
    new Date(data.timestamp_unix * 1000).toLocaleString("en-US") +
    " · Measured during this run.";
  $("download").disabled = false;
}
$("run").onclick = async () => {
  const button = $("run");
  button.disabled = true;
  $("interop-run").disabled = true;
  button.textContent = "Testing local connections and signatures…";
  $("download").disabled = true;
  $("status").textContent =
    "Generating keys and running actual TLS, signature, and rejection checks.";
  try {
    const res = await fetch("/api/run", {
      method: "POST",
      headers: { "X-PQC-Lab": "local" },
    });
    if (!res.ok) throw new Error("Request failed: HTTP " + res.status);
    render(await res.json());
  } catch (e) {
    $("status").textContent = e.message + " · Check that the local server is running.";
  } finally {
    button.disabled = false;
    $("interop-run").disabled = false;
    button.textContent = "Run again ↗";
  }
};
$("algorithm").onchange = showToken;
$("download").onclick = () => {
  if (!report) return;
  const url = URL.createObjectURL(
    new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }),
  );
  const a = el("a");
  a.href = url;
  a.download = "pqc-auth-lab-" + report.timestamp_unix + ".json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
};
$("copy").onclick = async () => {
  try {
    await navigator.clipboard.writeText($("jwt").value);
    $("copy").textContent = "Copied ✓";
    setTimeout(() => ($("copy").textContent = "Copy token"), 1500);
  } catch {
    $("jwt").select();
    $("status").textContent = "Token selected. Use your keyboard shortcut to copy.";
  }
};
for (const a of document.querySelectorAll("nav a"))
  a.onclick = () => {
    document
      .querySelectorAll("nav a")
      .forEach((x) => x.classList.remove("active"));
    a.classList.add("active");
  };
fetch("/api/health")
  .then((r) => {
    if (!r.ok) throw Error();
    return r.json();
  })
  .then(() => {
    $("health").textContent = "● Local server ready";
    $("health").classList.add("success");
  })
  .catch(() => {
    $("health").textContent = "Server unavailable";
    $("run").disabled = true;
    $("interop-run").disabled = true;
  });
