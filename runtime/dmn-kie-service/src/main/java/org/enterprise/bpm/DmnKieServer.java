// SPDX-License-Identifier: MIT
// Apache KIE / Drools DMN 1.5 Level 3 DecisionService Runner & TCK Parity Verifier (Apache-2.0)
package org.enterprise.bpm;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeParseException;
import java.util.*;
import java.util.concurrent.Executors;
import org.kie.api.KieServices;
import org.kie.api.builder.KieBuilder;
import org.kie.api.builder.KieFileSystem;
import org.kie.api.runtime.KieContainer;
import org.kie.dmn.api.core.*;

public final class DmnKieServer {
  private static final ObjectMapper MAPPER = new ObjectMapper();
  private static final int MAX_BODY_BYTES = 65_536;
  private static final String NS_DMN01 = "https://example.org/enterprise-bpm-grc-studio/dmn/dmn-01";
  private static final String NS_DMN02 = "https://example.org/enterprise-bpm-grc-studio/dmn/dmn-02";
  private static final String NAME_DMN01 = "DMN-01 Enterprise Change Risk Governance (Level 3 DRD)";
  private static final String NAME_DMN02 = "DMN-02 Enterprise Incident Severity Routing";
  private static final String DS_DMN01 = "Change Risk Governance Decision Service";

  public static void main(String[] args) throws Exception {
    String modelDir = System.getenv().getOrDefault("DMN_MODELS_DIR", "/app/models/dmn");
    DMNRuntime runtime = buildRuntime(new File(modelDir));

    if (Arrays.asList(args).contains("--run-tck-parity")) {
      runTckParity(runtime);
      return;
    }

    int port = Integer.parseInt(System.getenv().getOrDefault("PORT", "8081"));
    HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);
    server.setExecutor(Executors.newFixedThreadPool(4));
    server.createContext("/health", ex -> respond(ex, 200, Map.of("status", "UP", "engine", "Apache KIE Drools DMN 1.5")));
    server.createContext("/dmn/v1/evaluate/DS_ChangeRiskGovernance", ex -> handleDmn01(ex, runtime));
    server.createContext("/dmn/v1/evaluate/DMN-02", ex -> handleDmn02(ex, runtime));
    server.start();
    System.out.println("Apache KIE DMN 1.5 Level 3 server listening on :" + port);
  }

  private static void handleDmn01(HttpExchange ex, DMNRuntime runtime) throws IOException {
    Map<String, Object> body = readJsonPostBody(ex);
    if (body == null) return;
    DMNModel model = runtime.getModel(NS_DMN01, NAME_DMN01);
    DMNContext ctx = runtime.newContext();
    for (Map.Entry<String, Object> entry : body.entrySet()) {
      String k = entry.getKey();
      Object v = entry.getValue();
      if ("planned_deploy_ts".equals(k) && v != null) {
        if (!(v instanceof String s)) {
          respond(ex, 400, Map.of("error", "INVALID_TIMESTAMP", "field", k));
          return;
        }
        try {
          ctx.set(k, ZonedDateTime.parse(s).withZoneSameInstant(ZoneOffset.UTC));
        } catch (DateTimeParseException e) {
          respond(ex, 400, Map.of("error", "INVALID_TIMESTAMP", "field", k));
          return;
        }
      } else {
        ctx.set(k, v);
      }
    }
    DMNResult res = runtime.evaluateDecisionService(model, ctx, DS_DMN01);
    Map<String, Object> out = new LinkedHashMap<>();
    res.getDecisionResults().forEach(dr -> out.put(dr.getDecisionName(), dr.getResult()));
    out.put("hasErrors", res.hasErrors());
    respond(ex, res.hasErrors() ? 422 : 200, out);
  }

  private static void handleDmn02(HttpExchange ex, DMNRuntime runtime) throws IOException {
    Map<String, Object> body = readJsonPostBody(ex);
    if (body == null) return;
    DMNModel model = runtime.getModel(NS_DMN02, NAME_DMN02);
    DMNContext ctx = runtime.newContext();
    body.forEach(ctx::set);
    DMNResult res = runtime.evaluateAll(model, ctx);
    Map<String, Object> out = new LinkedHashMap<>();
    res.getDecisionResults().forEach(dr -> out.put(dr.getDecisionName(), dr.getResult()));
    out.put("hasErrors", res.hasErrors());
    respond(ex, res.hasErrors() ? 422 : 200, out);
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> readJsonPostBody(HttpExchange ex) throws IOException {
    if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
      respond(ex, 405, Map.of("error", "METHOD_NOT_ALLOWED"));
      return null;
    }
    byte[] raw = ex.getRequestBody().readNBytes(MAX_BODY_BYTES + 1);
    if (raw.length > MAX_BODY_BYTES) {
      respond(ex, 413, Map.of("error", "PAYLOAD_TOO_LARGE", "max_bytes", MAX_BODY_BYTES));
      return null;
    }
    try {
      Object parsed = MAPPER.readValue(raw, Object.class);
      if (!(parsed instanceof Map<?, ?> map)) {
        respond(ex, 400, Map.of("error", "INVALID_JSON_OBJECT"));
        return null;
      }
      return (Map<String, Object>) map;
    } catch (JsonProcessingException | IllegalArgumentException e) {
      respond(ex, 400, Map.of("error", "INVALID_JSON"));
      return null;
    }
  }

  private static DMNRuntime buildRuntime(File dir) {
    KieServices ks = KieServices.Factory.get();
    KieFileSystem kfs = ks.newKieFileSystem();
    for (String f : List.of("DMN-01-change-risk-matrix.dmn", "DMN-02-incident-severity-routing.dmn")) {
      kfs.write(ks.getResources().newFileSystemResource(new File(dir, f)));
    }
    KieBuilder kb = ks.newKieBuilder(kfs).buildAll();
    if (kb.getResults().hasMessages(org.kie.api.builder.Message.Level.ERROR)) {
      throw new IllegalStateException("DMN compile error: " + kb.getResults());
    }
    KieContainer kc = ks.newKieContainer(ks.getRepository().getDefaultReleaseId());
    return kc.newKieSession().getKieRuntime(DMNRuntime.class);
  }

  private static DMNResult evalDmn01(DMNRuntime rt, DMNModel m, String scope, String tier,
      Boolean regData, String dataClass, Boolean rollback, String isoTs) {
    DMNContext c = rt.newContext();
    c.set("change_scope", scope);
    c.set("service_tier", tier);
    c.set("touches_regulated_data", regData);
    c.set("data_classification", dataClass);
    c.set("has_automated_rollback", rollback);
    c.set("planned_deploy_ts", isoTs == null ? null : ZonedDateTime.parse(isoTs).withZoneSameInstant(ZoneOffset.UTC));
    return rt.evaluateDecisionService(m, c, DS_DMN01);
  }

  private static DMNResult evalDmn02(DMNRuntime rt, DMNModel m, Boolean sec, Boolean outage, Integer rec7d) {
    DMNContext c = rt.newContext();
    c.set("security_or_data_exposure", sec);
    c.set("service_outage_tier1", outage);
    c.set("recurrence_7d", rec7d);
    return rt.evaluateAll(m, c);
  }

  private static void assertEq(String msg, Object expected, Object actual) {
    if (!Objects.equals(expected, actual)) {
      throw new AssertionError(msg + ": expected=" + expected + " actual=" + actual);
    }
  }

  private static void assertTrue(String msg, boolean cond) {
    if (!cond) throw new AssertionError(msg);
  }

  private static void runTckParity(DMNRuntime runtime) {
    DMNModel m1 = runtime.getModel(NS_DMN01, NAME_DMN01);
    DMNModel m2 = runtime.getModel(NS_DMN02, NAME_DMN02);
    int passed = 0;

    // 1. DMN-01: Standard LOW outside freeze window
    DMNResult r1 = evalDmn01(runtime, m1, "documentation", "tier-3", false, "PUBLIC", true, "2026-05-05T10:00:00Z");
    Map<?, ?> g1 = (Map<?, ?>) r1.getDecisionResultByName("Change Risk and Approval Gate").getResult();
    List<?> e1 = (List<?>) r1.getDecisionResultByName("Required Evidence Artifacts").getResult();
    assertEq("V1 risk", "LOW", g1.get("risk_level"));
    assertEq("V1 gate", "AUTO_STANDARD", g1.get("approval_gate"));
    assertEq("V1 approvers", 0, ((Number) g1.get("min_approvers")).intValue());
    assertTrue("V1 evidence", e1.contains("SAST_AND_CI_RECEIPT") && e1.contains("ROLLBACK_DRY_RUN_LOG") && !e1.contains("FREEZE_WINDOW_WAIVER"));
    passed++;

    // 2. DMN-01: Freeze-window escalation (Saturday) + FREEZE_WINDOW_WAIVER
    DMNResult r2 = evalDmn01(runtime, m1, "documentation", "tier-3", false, "PUBLIC", true, "2026-05-09T10:00:00Z");
    Map<?, ?> g2 = (Map<?, ?>) r2.getDecisionResultByName("Change Risk and Approval Gate").getResult();
    List<?> e2 = (List<?>) r2.getDecisionResultByName("Required Evidence Artifacts").getResult();
    assertEq("V2 gate", "PEER_AND_OWNER_APPROVAL", g2.get("approval_gate"));
    assertTrue("V2 waiver", e2.contains("FREEZE_WINDOW_WAIVER"));
    passed++;

    // 2b. DMN-01: Timezone bypass prevention (Fri 15:00-08:00 == Fri 23:00 UTC -> freeze window)
    DMNResult r2b = evalDmn01(runtime, m1, "documentation", "tier-3", false, "PUBLIC", true, "2026-05-08T15:00:00-08:00");
    Map<?, ?> g2b = (Map<?, ?>) r2b.getDecisionResultByName("Change Risk and Approval Gate").getResult();
    List<?> e2b = (List<?>) r2b.getDecisionResultByName("Required Evidence Artifacts").getResult();
    assertEq("V2b tz-bypass gate", "PEER_AND_OWNER_APPROVAL", g2b.get("approval_gate"));
    assertTrue("V2b tz-bypass waiver", e2b.contains("FREEZE_WINDOW_WAIVER"));
    passed++;

    // 3. DMN-01: Monotonicity Blast=4 + INTERNAL + rollback=false + freeze -> CRITICAL / CAB_DUAL_APPROVAL (2)
    DMNResult r3 = evalDmn01(runtime, m1, "iam_security_policy", "tier-2", false, "INTERNAL", false, "2026-05-09T10:00:00Z");
    Map<?, ?> g3 = (Map<?, ?>) r3.getDecisionResultByName("Change Risk and Approval Gate").getResult();
    List<?> e3 = (List<?>) r3.getDecisionResultByName("Required Evidence Artifacts").getResult();
    assertEq("V3 risk", "CRITICAL", g3.get("risk_level"));
    assertEq("V3 gate", "CAB_DUAL_APPROVAL", g3.get("approval_gate"));
    assertEq("V3 approvers", 2, ((Number) g3.get("min_approvers")).intValue());
    assertTrue("V3 evidence", e3.contains("MANUAL_BACKOUT_RUNBOOK") && e3.contains("SIGNED_CAB_MINUTES") && e3.contains("FREEZE_WINDOW_WAIVER"));
    passed++;

    // 4. DMN-01: Blast=4 + INTERNAL + rollback=true outside freeze -> HIGH / CAB_REVIEW (1)
    DMNResult r4 = evalDmn01(runtime, m1, "database_schema", "tier-2", false, "INTERNAL", true, "2026-05-05T10:00:00Z");
    Map<?, ?> g4 = (Map<?, ?>) r4.getDecisionResultByName("Change Risk and Approval Gate").getResult();
    List<?> e4 = (List<?>) r4.getDecisionResultByName("Required Evidence Artifacts").getResult();
    assertEq("V4 risk", "HIGH", g4.get("risk_level"));
    assertEq("V4 gate", "CAB_REVIEW", g4.get("approval_gate"));
    assertEq("V4 approvers", 1, ((Number) g4.get("min_approvers")).intValue());
    assertTrue("V4 evidence", e4.contains("ROLLBACK_DRY_RUN_LOG") && e4.contains("SIGNED_CAB_MINUTES") && !e4.contains("FREEZE_WINDOW_WAIVER"));
    passed++;

    // 5. DMN-01: planned_deploy_ts=null fail-closed -> freeze window + FREEZE_WINDOW_WAIVER
    DMNResult r5 = evalDmn01(runtime, m1, "documentation", "tier-3", false, "PUBLIC", true, null);
    Map<?, ?> g5 = (Map<?, ?>) r5.getDecisionResultByName("Change Risk and Approval Gate").getResult();
    List<?> e5 = (List<?>) r5.getDecisionResultByName("Required Evidence Artifacts").getResult();
    assertEq("V5 gate", "PEER_AND_OWNER_APPROVAL", g5.get("approval_gate"));
    assertTrue("V5 waiver", e5.contains("FREEZE_WINDOW_WAIVER"));
    passed++;

    // 6. DMN-01: has_automated_rollback=null fail-closed -> MANUAL_BACKOUT_RUNBOOK + CAB_DUAL_APPROVAL
    DMNResult r6 = evalDmn01(runtime, m1, "iam_security_policy", "tier-1", true, "REGULATED_SOX_PII", null, null);
    Map<?, ?> g6 = (Map<?, ?>) r6.getDecisionResultByName("Change Risk and Approval Gate").getResult();
    List<?> e6 = (List<?>) r6.getDecisionResultByName("Required Evidence Artifacts").getResult();
    assertEq("V6 gate", "CAB_DUAL_APPROVAL", g6.get("approval_gate"));
    assertEq("V6 approvers", 2, ((Number) g6.get("min_approvers")).intValue());
    assertTrue("V6 evidence", e6.contains("MANUAL_BACKOUT_RUNBOOK") && e6.contains("FREEZE_WINDOW_WAIVER") && e6.contains("DPO_COMPLIANCE_SIGNOFF"));
    passed++;

    // 7. DMN-01: All-null inputs fail-closed (either explicit CAB_DUAL_APPROVAL or KIE error -> HTTP 422 fail-closed)
    DMNResult r7 = evalDmn01(runtime, m1, null, null, null, null, null, null);
    Map<?, ?> g7 = (Map<?, ?>) r7.getDecisionResultByName("Change Risk and Approval Gate").getResult();
    assertTrue("V7 all-null fail-closed", r7.hasErrors() || (g7 != null && "CAB_DUAL_APPROVAL".equals(g7.get("approval_gate"))));
    passed++;

    // 8. DMN-02: INC_R1 security/data exposure -> SEV-1
    DMNResult d8 = evalDmn02(runtime, m2, true, false, 0);
    Map<?, ?> s8 = (Map<?, ?>) d8.getDecisionResultByName("Incident Severity and SLA Routing").getResult();
    assertEq("V8 sev", "SEV-1", s8.get("severity"));
    assertEq("V8 sla", "15m_SECURITY_COMMANDER", s8.get("response_sla"));
    passed++;

    // 9. DMN-02: INC_R2 Tier-1 outage -> SEV-2
    DMNResult d9 = evalDmn02(runtime, m2, false, true, 0);
    Map<?, ?> s9 = (Map<?, ?>) d9.getDecisionResultByName("Incident Severity and SLA Routing").getResult();
    assertEq("V9 sev", "SEV-2", s9.get("severity"));
    assertEq("V9 sla", "2h_ONCALL_SRE", s9.get("response_sla"));
    passed++;

    // 10. DMN-02: INC_R3 recurrence >= 3 -> SEV-2
    DMNResult d10 = evalDmn02(runtime, m2, false, false, 3);
    Map<?, ?> s10 = (Map<?, ?>) d10.getDecisionResultByName("Incident Severity and SLA Routing").getResult();
    assertEq("V10 sev", "SEV-2", s10.get("severity"));
    assertEq("V10 pir", "MANDATORY_PIR_AND_TEST", s10.get("pir_requirement"));
    passed++;

    // 11. DMN-02: INC_R4 recurrence < 3 -> SEV-3
    DMNResult d11 = evalDmn02(runtime, m2, false, false, 2);
    Map<?, ?> s11 = (Map<?, ?>) d11.getDecisionResultByName("Incident Severity and SLA Routing").getResult();
    assertEq("V11 sev", "SEV-3", s11.get("severity"));
    assertEq("V11 sla", "1BD_QUEUE", s11.get("response_sla"));
    passed++;

    // 12. DMN-02: recurrence_7d = -1 fail-closed (allowedValues violation -> hasErrors/422 or default SEV-1)
    DMNResult d12 = evalDmn02(runtime, m2, false, false, -1);
    Map<?, ?> s12 = (Map<?, ?>) d12.getDecisionResultByName("Incident Severity and SLA Routing").getResult();
    assertTrue("V12 negative recurrence fail-closed", d12.hasErrors() || (s12 != null && "SEV-1".equals(s12.get("severity"))));
    passed++;

    // 13. DMN-02: all-null fail-closed (hasErrors/422 or default SEV-1)
    DMNResult d13 = evalDmn02(runtime, m2, null, null, null);
    Map<?, ?> s13 = (Map<?, ?>) d13.getDecisionResultByName("Incident Severity and SLA Routing").getResult();
    assertTrue("V13 all-null fail-closed", d13.hasErrors() || (s13 != null && "SEV-1".equals(s13.get("severity"))));
    passed++;

    System.out.println("{\"status\":\"PASS\",\"engine\":\"Apache KIE Drools DMN 1.5\",\"vectors_passed\":" + passed + "}");
  }

  private static void respond(HttpExchange ex, int status, Object body) throws IOException {
    byte[] bytes = MAPPER.writeValueAsBytes(body);
    ex.getResponseHeaders().set("Content-Type", "application/json");
    ex.sendResponseHeaders(status, bytes.length);
    try (OutputStream os = ex.getResponseBody()) {
      os.write(bytes);
    }
  }
}
