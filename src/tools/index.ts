import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import { NETWORK_TOOLS, handleNetworkTool, isNetworkTool } from './network.js';
import { POLICY_TOOLS, handlePolicyTool, isPolicyTool } from './policies.js';
import { INCIDENT_TOOLS, handleIncidentTool, isIncidentTool } from './incidents.js';
import { QUARANTINE_TOOLS, handleQuarantineTool, isQuarantineTool } from './quarantine.js';
import { REPORT_TOOLS, handleReportTool, isReportTool } from './reports.js';
import type { CallToolResult } from './types.js';

/**
 * Every tool in this server only reads from GravityZone, so each one is
 * labelled read-only. Clients use these hints to tell reads from changes.
 * A tool that changes anything must set its own annotations instead.
 */
export const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
} as const;

export const ALL_TOOLS: Tool[] = [
  ...NETWORK_TOOLS,
  ...POLICY_TOOLS,
  ...INCIDENT_TOOLS,
  ...QUARANTINE_TOOLS,
  ...REPORT_TOOLS,
].map((tool) => ({ ...tool, annotations: tool.annotations ?? { ...READ_ONLY_ANNOTATIONS } }));

export async function dispatchToolCall(name: string, args: Record<string, unknown>): Promise<CallToolResult> {
  if (isNetworkTool(name)) return handleNetworkTool(name, args);
  if (isPolicyTool(name)) return handlePolicyTool(name, args);
  if (isIncidentTool(name)) return handleIncidentTool(name, args);
  if (isQuarantineTool(name)) return handleQuarantineTool(name, args);
  if (isReportTool(name)) return handleReportTool(name, args);
  return { content: [{ type: 'text', text: `Unknown tool: ${name}` }], isError: true };
}
