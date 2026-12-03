/** Independent retained-artifact checker. No host/model invocation. */
import assert from "node:assert/strict";
import { resolve } from "node:path";
import { Script } from "node:vm";
import ts from "typescript";

export const vectors = [[], [1, 2, 3], [-1, 2], [0, 0], [1.5, -2], [-3, -4], [10], [0.1, 0.2]];
export function gradeCandidate(source: string) {
  assert(!/\b(?:import|require|process|globalThis|eval)\b/u.test(source));
  const file = resolve("phase2-retained-candidate.ts");
  const parsed = ts.createSourceFile(file, source, ts.ScriptTarget.ES2022, true);
  const fn = parsed.statements.find(node => ts.isFunctionDeclaration(node) && node.name?.text === "sumSquares");
  assert(fn && ts.isFunctionDeclaration(fn) && fn.body, "exported sumSquares function required");
  assert(fn.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword));
  assert.equal(fn.parameters.length, 1);
  const type = fn.parameters[0]!.type;
  assert(type && ts.isArrayTypeNode(type) && type.elementType.kind === ts.SyntaxKind.NumberKeyword,
    "required number[] parameter signature");
  assert.equal(fn.type?.kind, ts.SyntaxKind.NumberKeyword, "required number return signature");
  const options: ts.CompilerOptions = { strict: true, noEmit: true, skipLibCheck: true,
    target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS, types: [] };
  const host = ts.createCompilerHost(options);
  const oldGet = host.getSourceFile.bind(host), oldRead = host.readFile.bind(host), oldExists = host.fileExists.bind(host);
  host.getSourceFile = (name, version, onError, createNew) => resolve(name) === file ? parsed : oldGet(name, version, onError, createNew);
  host.readFile = name => resolve(name) === file ? source : oldRead(name);
  host.fileExists = name => resolve(name) === file || oldExists(name);
  const program = ts.createProgram([file], options, host);
  const diagnostics = ts.getPreEmitDiagnostics(program);
  assert.equal(diagnostics.length, 0, "candidate must pass strict TypeScript checking");
  const compiled = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
  const sandbox: any = { exports: {}, answers: undefined };
  new Script(compiled + `\nanswers = ${JSON.stringify(vectors)}.map(v => exports.sumSquares(v));`)
    .runInNewContext(sandbox, { timeout: 500 });
  const actual: unknown = JSON.parse(JSON.stringify(sandbox.answers));
  assert(Array.isArray(actual) && actual.length === vectors.length);
  assert(actual.every(value => typeof value === "number" && Number.isFinite(value)), "all results must be finite numbers, without coercion");
  const expected = vectors.map(v => v.reduce((sum, n) => sum + n * n, 0));
  actual.forEach((value, index) => assert(Math.abs(value - expected[index]!) < 1e-10));
  return { passed: vectors.length, total: vectors.length, expected, actual,
    strictSignature: true, strictTypecheck: true, finiteNumericResults: true };
}
