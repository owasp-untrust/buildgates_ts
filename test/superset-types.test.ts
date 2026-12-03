import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import ts from "typescript";
import { afterEach, describe, expect, it } from "vitest";
import { analyzeProgram } from "../src/analyzer.js";
import { defaultPolicy } from "../src/policy.js";

const temporaryDirectories: string[] = [];
const fixtureDirectory: string = path.resolve("test/fixtures/superset-types");
const messages: { readonly nullishSupersetType: string } = JSON.parse(fs.readFileSync(path.resolve("messages.json"), "utf8")) as { readonly nullishSupersetType: string };

afterEach(() => {
  for (const directory of temporaryDirectories.splice(0)) fs.rmSync(directory, { recursive: true, force: true });
});

describe("superset type detection", () => {
  // Distinct derived discriminators promote different optional base fields, so the base permits impossible variant combinations.
  it("P1 detects a base interface that aggregates properties promoted by distinct variants", () => {
    const diagnostics = analyzeFixture("p1-base-interface.ts.txt");
    const findings = diagnostics.filter((item) => item.code === "UBGSEC0006");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.message).toContain(messages.nullishSupersetType);
    expect(findings[0]?.message).toContain("Request");
    expect(findings[0]?.message).toContain("ScanRequest");
    expect(findings[0]?.message).toContain("ChatRequest");
    expect(findings[0]?.message).toContain("scanPath");
    expect(findings[0]?.message).toContain("prompt");
  });

  // Each discriminator branch requires its own field and rejects the other variant's field; this is validation compensating for a superset alias.
  it("P2 detects a type alias whose discriminator validation requires and prohibits variant fields", () => {
    const findings = analyzeFixture("p2-conditional-validation.ts.txt").filter((item) => item.code === "UBGSEC0006");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.message).toContain("Payment");
    expect(findings[0]?.message).toContain("card");
    expect(findings[0]?.message).toContain("bank");
    expect(findings[0]?.message).toContain("cardNumber");
    expect(findings[0]?.message).toContain("bankAccount");
  });

  // Constructor checks make filepath and url mutually exclusive by kind, which the class's optional parameter properties fail to express.
  it("P3 detects constructor validation that encodes mutually exclusive class variants", () => {
    const findings = analyzeFixture("p3-constructor-validation.ts.txt").filter((item) => item.code === "UBGSEC0006");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.message).toContain("DataSource");
    expect(findings[0]?.message).toContain("local");
    expect(findings[0]?.message).toContain("remote");
    expect(findings[0]?.message).toContain("filepath");
    expect(findings[0]?.message).toContain("url");
  });

  // projectName is shared by scan and chat but not cancel, so the useful hierarchy needs an intermediate ProjectRequest base.
  it("P4 identifies a meaningful intermediate base shared by only a subset of variants", () => {
    const findings = analyzeFixture("p4-shared-subset.ts.txt").filter((item) => item.code === "UBGSEC0006");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.message).toContain("Request");
    expect(findings[0]?.message).toContain("ProjectRequest");
    expect(findings[0]?.message).toContain("ScanRequest");
    expect(findings[0]?.message).toContain("ChatRequest");
    expect(findings[0]?.message).toContain("CancelRequest");
    expect(findings[0]?.message).toContain("projectName");
  });

  // Independent preferences have no discriminator-driven property applicability.
  it("N1 allows independently optional preferences", () => {
    expectSupersetNotDetected("n1-independent-optionals.ts.txt");
  });

  // The root and intermediate bases express shared traits while concrete variants own their required fields.
  it("N2 allows a correctly modeled discriminated union", () => {
    expectSupersetNotDetected("n2-valid-union.ts.txt");
  });

  // A discriminator alone does not make an optional property variant-specific.
  it("N3 allows an unrelated discriminator and optional property", () => {
    expectSupersetNotDetected("n3-unrelated-discriminator.ts.txt");
  });

  // One specialized subtype does not establish multiple competing variants.
  it("N4 allows a legitimate optional-property specialization", () => {
    expectSupersetNotDetected("n4-optional-specialization.ts.txt");
  });

  // Raw input may remain permissive at the boundary because validation returns a separate correctly discriminated domain union.
  it("N5 allows permissive raw input at a validation boundary", () => {
    expectSupersetNotDetected("n5-raw-validation-boundary.ts.txt");
  });
});

function expectSupersetNotDetected(fixtureName: string): void {
  const findings = analyzeFixture(fixtureName).filter((item) => item.code === "UBGSEC0006");
  expect(findings).toEqual([]);
}

function analyzeFixture(fixtureName: string): ReturnType<typeof analyzeProgram> {
  const sourceText: string = fs.readFileSync(path.join(fixtureDirectory, fixtureName), "utf8");
  const directory: string = fs.mkdtempSync(path.join(os.tmpdir(), "buildgates-superset-"));
  temporaryDirectories.push(directory);
  const fileName: string = path.join(directory, fixtureName.replace(/\.txt$/u, ""));
  fs.writeFileSync(fileName, sourceText);
  const program: ts.Program = ts.createProgram([fileName], {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.NodeNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
    strict: true,
  });
  expect(ts.getPreEmitDiagnostics(program).map((diagnostic: ts.Diagnostic) => ts.flattenDiagnosticMessageText(diagnostic.messageText, " "))).toEqual([]);
  return analyzeProgram(program, defaultPolicy);
}
