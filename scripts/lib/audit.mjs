// Shared by the two end-to-end scripts: start the server as a child process,
// and check tool results against the schemas the server itself published.

import { fileURLToPath } from "node:url";
import { Ajv2020 } from "ajv/dist/2020.js";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";

export const ENTRY = fileURLToPath(new URL("../../dist/index.js", import.meta.url));

/** BLAME_COMMAND lets you point the scripts at an installed copy, e.g. "npx -y github:ACHultman/Blame". */
export async function connect(name) {
  const [command, ...args] = process.env.BLAME_COMMAND?.split(" ") ?? [process.execPath, ENTRY];
  const transport = new StdioClientTransport({ command, args, stderr: "inherit" });
  const client = new Client({ name, version: "0.0.0" });
  await client.connect(transport);
  return { client, transport };
}

/**
 * Returns a function that calls a tool and reports whether the result matches
 * the tool's declared output schema. Strict Ajv, compiled from tools/list.
 */
export function auditor(client, tools) {
  const ajv = new Ajv2020({ strict: true, allErrors: true });
  const validators = new Map(
    tools.map((tool) => [tool.name, { input: ajv.compile(tool.inputSchema), output: ajv.compile(tool.outputSchema) }]),
  );
  return async function call(name, args) {
    const validate = validators.get(name);
    if (!validate) throw new Error(`The server does not list a tool called ${name}.`);
    const problems = [];
    if (!validate.input(args)) problems.push(`arguments rejected by the input schema: ${ajv.errorsText(validate.input.errors)}`);
    const result = await client.callTool({ name, arguments: args });
    const text = result.content.find((block) => block.type === "text")?.text ?? "";
    if (text === "") problems.push("no text content");
    if (result.isError) {
      if (result.structuredContent !== undefined) problems.push("an error result carried structuredContent");
    } else if (result.structuredContent === undefined) {
      problems.push("no structuredContent");
    } else if (!validate.output(result.structuredContent)) {
      problems.push(`structuredContent does not match the output schema: ${ajv.errorsText(validate.output.errors)}`);
    }
    return { result, text, problems };
  };
}
