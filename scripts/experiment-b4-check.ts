import { execFile } from "node:child_process";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";
import ts from "typescript";

const execFileAsync = promisify(execFile);

export interface ApplicationCheck {
  args: unknown[];
  result?: unknown;
  error?: string;
}

export interface WorkflowMilestone {
  id: string;
  signature: string;
  requirement: string;
  checks: ApplicationCheck[];
}

export const initialSource = "export interface Task { id: string; title: string; done: boolean }\n";

export function candidateFunction(answer: string, milestone: WorkflowMilestone): string | null {
  const code = answer.trim().replace(/^```(?:typescript|ts)?\s*\n([\s\S]*?)\n```$/u, "$1");
  if (code.length > 8_192) return null;
  const source = ts.createSourceFile("candidate.ts", code, ts.ScriptTarget.ESNext, true);
  const statement = source.statements[0];
  const name = milestone.signature.split("(", 1)[0];
  if (source.statements.length !== 1 || !statement || !ts.isFunctionDeclaration(statement) ||
      statement.name?.text !== name || !statement.body ||
      !statement.modifiers?.some(({ kind }) => kind === ts.SyntaxKind.ExportKeyword)) return null;
  let allowed = true;
  const visit = (node: ts.Node) => {
    // Keep this fixture in the pure, synchronous task-list subset. The child
    // also runs with no network or write permissions; this is not a sandbox claim.
    if (ts.isIdentifier(node) && /^(?:import|require|eval|Function|globalThis|process|fetch|WebAssembly|constructor|__proto__)$/u.test(node.text)) {
      allowed = false;
    }
    if (node.kind === ts.SyntaxKind.ImportKeyword || ts.isAwaitExpression(node) || ts.isYieldExpression(node)) allowed = false;
    ts.forEachChild(node, visit);
  };
  visit(source);
  return allowed ? `${code}\n` : null;
}

const testDriver = `
import { isDeepStrictEqual } from 'node:util';
import { readFileSync } from 'node:fs';
import * as app from './app.mjs';
const cases = JSON.parse(readFileSync(new URL('./checks.json', import.meta.url), 'utf8'));
function freeze(value) {
  if (value && typeof value === 'object') { Object.values(value).forEach(freeze); Object.freeze(value); }
  return value;
}
const results = cases.map(({name, checks}) => ({ name, outcomes: checks.map(({args, result, error}) => {
  try {
    const actual = app[name](...freeze(args));
    return error === undefined && isDeepStrictEqual(actual, result);
  }
  catch (caught) { return error !== undefined && caught instanceof Error && caught.name === error; }
}) }));
process.stdout.write(JSON.stringify(results));
`;

/** Execute independent checks in a disposable, timed, read-only Node child. */
export async function checkApplication(workspace: string, source: string, milestones: readonly WorkflowMilestone[]) {
  const checks = milestones.map(({ signature, checks }) => ({ name: signature.split("(", 1)[0], checks }));
  const emitted = ts.transpileModule(source, {
    fileName: "app.ts", reportDiagnostics: true,
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022, isolatedModules: true },
  });
  const total = checks.reduce((sum, entry) => sum + entry.checks.length, 0);
  if (emitted.diagnostics?.some(({ category }) => category === ts.DiagnosticCategory.Error)) {
    return { passed: 0, total, status: "syntax-error" };
  }
  await Promise.all([
    writeFile(join(workspace, "app.mjs"), emitted.outputText),
    writeFile(join(workspace, "check.mjs"), testDriver),
    writeFile(join(workspace, "checks.json"), JSON.stringify(checks)),
  ]);
  try {
    const { stdout } = await execFileAsync(process.execPath, ["--permission", `--allow-fs-read=${workspace}`, join(workspace, "check.mjs")], {
      cwd: workspace, timeout: 3_000, maxBuffer: 64 * 1024, env: {}, killSignal: "SIGKILL",
    });
    const results = JSON.parse(stdout) as Array<{ name: string; outcomes: boolean[] }>;
    if (!Array.isArray(results) || results.length !== checks.length || results.some((result, index) =>
      result.name !== checks[index]?.name || !Array.isArray(result.outcomes) ||
      result.outcomes.length !== checks[index]?.checks.length || result.outcomes.some((pass) => typeof pass !== "boolean"))) {
      return { passed: 0, total, status: "invalid-result" };
    }
    const passed = results.flatMap(({ outcomes }) => outcomes).filter(Boolean).length;
    return { passed, total, status: passed === total ? "passed" : "failed" };
  } catch {
    return { passed: 0, total, status: "execution-failed" };
  }
}
