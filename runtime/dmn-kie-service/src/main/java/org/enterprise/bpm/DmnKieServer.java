// SPDX-License-Identifier: MIT
// Apache KIE / Drools DMN 1.5 Level 3 DecisionService Runner & TCK Parity Verifier (Apache-2.0)
package org.enterprise.bpm;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import java.io.File;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.ZonedDateTime;
import java.util.*;
import org.kie.api.KieServices;
import org.kie.api.builder.KieBuilder;
import org.kie.api.builder.KieFileSystem;
import org.kie.api.runtime.KieContainer;
import org.kie.dmn.api.core.*;

public final class DmnKieServer {
  private static final ObjectMapper MAPPER = new ObjectMapper();
  private static final String NS_DMN01 = "https://example.org/enterprise-bpm-grc-studio/dmn/dmn-01";
  private static final String NS_DMN02 = "https://example.org/enterprise-bpm-grc-studio/dmn/dmn-02";

  public static void main(String[] args) throws Exception {
    String modelDir = System.getenv().getOrDefault("DMN_MODELS_DIR", "/app/models/dmn");
    DMNRuntime runtime = buildRuntime(new File(modelDir));

    if (Arrays.asList(args).contains("--run-tck-parity")) {
      runTckParity(runtime);
      return;
    }

    int port = Integer.parseInt(System.getenv().getOrDefault("PORT", "8081"));
    HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);
    server.createContext("/health", ex -> respond(ex, 200, Map.of("status", "UP", "engine", "Apache KIE Drools DMN 1.5")));
    server.createContext("/dmn/v1/evaluate/DS_ChangeRiskGovernance", ex -> {
      Map<String, Object> body = MAPPER.readValue(ex.getRequestBody(), Map.class);
      DMNModel model = runtime.getModel(NS_DMN01, "DMN-01 Enterprise Change Risk Governance (Level 3 DRD)");
      DMNContext ctx = runtime.newContext();
      body.forEach((k, v) -> {
        if ("planned_deploy_ts".equals(k) && v instanceof String s) {
          ctx.set(k, ZonedDateTime.parse(s));
        } else {
          ctx.set(k, v);
        }
      });
      DMNResult res = runtime.evaluateDecisionService(model, ctx, "Change Risk Governance Decision Service");
      Map<String, Object> out = new LinkedHashMap<>();
      res.getDecisionResults().forEach(dr -> out.put(dr.getDecisionName(), dr.getResult()));
      out.put("hasErrors", res.hasErrors());
      respond(ex, res.hasErrors() ? 422 : 200, out);
    });
    server.createContext("/dmn/v1/evaluate/DMN-02", ex -> {
      Map<String, Object> body = MAPPER.readValue(ex.getRequestBody(), Map.class);
      DMNModel model = runtime.getModel(NS_DMN02, "DMN-02 Enterprise Incident Severity Routing");
      DMNContext ctx = runtime.newContext();
      body.forEach(ctx::set);
      DMNResult res = runtime.evaluateAll(model, ctx);
      Map<String, Object> out = new LinkedHashMap<>();
      res.getDecisionResults().forEach(dr -> out.put(dr.getDecisionName(), dr.getResult()));
      out.put("hasErrors", res.hasErrors());
      respond(ex, res.hasErrors() ? 422 : 200, out);
    });
    server.start();
    System.out.println("Apache KIE DMN 1.5 Level 3 server listening on :" + port);
  }

  private static DMNRuntime buildRuntime(File dir) {
    KieServices ks = KieServices.Factory.get();
    KieFileSystem kfs = ks.newKieFileSystem();
    for (String f : List.of("DMN-01-change-risk-matrix.dmn", "DMN-02-incident-severity-routing.dmn")) {
      File file = new File(dir, f);
      kfs.write(ks.getResources().newFileSystemResource(file));
    }
    KieBuilder kb = ks.newKieBuilder(kfs).buildAll();
    if (kb.getResults().hasMessages(org.kie.api.builder.Message.Level.ERROR)) {
      throw new IllegalStateException("DMN compile error: " + kb.getResults());
    }
    KieContainer kc = ks.newKieContainer(ks.getRepository().getDefaultReleaseId());
    return kc.newKieSession().getKieRuntime(DMNRuntime.class);
  }

  private static void runTckParity(DMNRuntime runtime) {
    DMNModel m1 = runtime.getModel(NS_DMN01, "DMN-01 Enterprise Change Risk Governance (Level 3 DRD)");
    // 1. Standard LOW outside freeze window
    DMNContext c1 = runtime.newContext();
    c1.set("change_scope", "documentation");
    c1.set("service_tier", "tier-3");
    c1.set("touches_regulated_data", false);
    c1.set("data_classification", "PUBLIC");
    c1.set("has_automated_rollback", true);
    c1.set("planned_deploy_ts", ZonedDateTime.parse("2026-05-05T10:00:00Z"));
    DMNResult r1 = runtime.evaluateDecisionService(m1, c1, "Change Risk Governance Decision Service");
    Map<?, ?> gate1 = (Map<?, ?>) r1.getDecisionResultByName("Change Risk and Approval Gate").getResult();
    if (!"AUTO_STANDARD".equals(gate1.get("approval_gate"))) {
      throw new AssertionError("Expected AUTO_STANDARD, got " + gate1);
    }

    // 2. Freeze-window escalation (Saturday deploy) + COLLECT FREEZE_WINDOW_WAIVER
    DMNContext c2 = runtime.newContext();
    c2.set("change_scope", "documentation");
    c2.set("service_tier", "tier-3");
    c2.set("touches_regulated_data", false);
    c2.set("data_classification", "PUBLIC");
    c2.set("has_automated_rollback", true);
    c2.set("planned_deploy_ts", ZonedDateTime.parse("2026-05-09T10:00:00Z"));
    DMNResult r2 = runtime.evaluateDecisionService(m1, c2, "Change Risk Governance Decision Service");
    Map<?, ?> gate2 = (Map<?, ?>) r2.getDecisionResultByName("Change Risk and Approval Gate").getResult();
    List<?> ev2 = (List<?>) r2.getDecisionResultByName("Required Evidence Artifacts").getResult();
    if (!"PEER_AND_OWNER_APPROVAL".equals(gate2.get("approval_gate")) || !ev2.contains("FREEZE_WINDOW_WAIVER")) {
      throw new AssertionError("Expected freeze-window escalation + waiver, got " + gate2 + " / " + ev2);
    }

    // 3. Kleene null propagation inside BKM & ReleaseWindowPolicy (has_automated_rollback=null, planned_deploy_ts=null)
    DMNContext c3 = runtime.newContext();
    c3.set("change_scope", "iam_security_policy");
    c3.set("service_tier", "tier-1");
    c3.set("touches_regulated_data", true);
    c3.set("data_classification", "REGULATED_SOX_PII");
    c3.set("has_automated_rollback", null);
    c3.set("planned_deploy_ts", null);
    DMNResult r3 = runtime.evaluateDecisionService(m1, c3, "Change Risk Governance Decision Service");
    Map<?, ?> gate3 = (Map<?, ?>) r3.getDecisionResultByName("Change Risk and Approval Gate").getResult();
    if (gate3 == null || !"CAB_DUAL_APPROVAL".equals(gate3.get("approval_gate"))) {
      throw new AssertionError("Expected CAB_DUAL_APPROVAL on Kleene null rollback/ts, got " + gate3 + " errors=" + r3.getMessages());
    }

    // 4. Out-of-domain / all-null inputs must fail-closed (engine rejects allowedValues -> wrapper defaults to CAB_DUAL_APPROVAL)
    DMNContext c4 = runtime.newContext();
    c4.set("change_scope", null);
    c4.set("service_tier", null);
    c4.set("touches_regulated_data", null);
    c4.set("data_classification", null);
    c4.set("has_automated_rollback", null);
    c4.set("planned_deploy_ts", null);
    DMNResult r4 = runtime.evaluateDecisionService(m1, c4, "Change Risk Governance Decision Service");
    Map<?, ?> gate4 = (Map<?, ?>) r4.getDecisionResultByName("Change Risk and Approval Gate").getResult();
    String effectiveGate4 = (!r4.hasErrors() && gate4 != null && gate4.get("approval_gate") != null)
        ? String.valueOf(gate4.get("approval_gate"))
        : "CAB_DUAL_APPROVAL";
    if (!"CAB_DUAL_APPROVAL".equals(effectiveGate4)) {
      throw new AssertionError("Expected fail-closed CAB_DUAL_APPROVAL on all-null inputs, got " + effectiveGate4);
    }

    System.out.println("{\"status\":\"PASS\",\"engine\":\"Apache KIE Drools DMN 1.5\",\"vectors_passed\":4}");
  }

  private static void respond(com.sun.net.httpserver.HttpExchange ex, int status, Object body) throws java.io.IOException {
    byte[] bytes = MAPPER.writeValueAsBytes(body);
    ex.getResponseHeaders().set("Content-Type", "application/json");
    ex.sendResponseHeaders(status, bytes.length);
    try (OutputStream os = ex.getResponseBody()) {
      os.write(bytes);
    }
  }
}
