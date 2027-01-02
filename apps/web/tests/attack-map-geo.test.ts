import { describe, expect, test } from "bun:test";
import {
  DEFAULT_HQ_GEO,
  buildDemoAttackFlows,
  classifyClientIpGeo,
  computeArcControlPoint,
  projectEquirectangular,
} from "../src/lib/attack-map-geo";

describe("attack-map-geo helpers", () => {
  test("projects coordinates within canvas bounds", () => {
    const center = projectEquirectangular(0, 0, 1000, 500);
    expect(center.x).toBe(500);
    expect(center.y).toBe(250);

    const hq = projectEquirectangular(24.7136, 46.6753, 1000, 500);
    expect(hq.x).toBeGreaterThan(500);
    expect(hq.y).toBeLessThan(250);
  });

  test("computes elevated arc control point above midpoint", () => {
    const p1 = { x: 200, y: 200 };
    const p2 = { x: 600, y: 220 };
    const ctrl = computeArcControlPoint(p1, p2);
    expect(ctrl.x).toBe(400);
    expect(ctrl.y).toBeLessThan(210);
  });

  test("classifies RFC1918 and loopback IPs as private HQ and public IPs as RIR regions", () => {
    expect(classifyClientIpGeo("10.0.0.1", DEFAULT_HQ_GEO).is_private).toBe(
      true,
    );
    expect(classifyClientIpGeo("192.168.1.9", DEFAULT_HQ_GEO).is_private).toBe(
      true,
    );
    expect(classifyClientIpGeo("127.0.0.1", DEFAULT_HQ_GEO).is_private).toBe(
      true,
    );

    const ripe = classifyClientIpGeo("185.220.1.9", DEFAULT_HQ_GEO);
    expect(ripe.is_private).toBe(false);
    expect(ripe.label).toBe("RIPE NCC Region");

    const apnic = classifyClientIpGeo("103.21.244.12", DEFAULT_HQ_GEO);
    expect(apnic.is_private).toBe(false);
    expect(apnic.label).toBe("APNIC Region");
  });

  test("builds explicit demo attack flows targeting HQ", () => {
    const flows = buildDemoAttackFlows(DEFAULT_HQ_GEO);
    expect(flows.length).toBeGreaterThanOrEqual(4);
    for (const flow of flows) {
      expect(flow.signature).toContain("Demo");
      expect(flow.destination_geo.is_private).toBe(true);
      expect(flow.source_geo.is_private).toBe(false);
    }
  });
});
