import { createHash } from 'node:crypto';

import type {
  IExecuteFunctions,
  INodeExecutionData,
  INodeType,
  INodeTypeDescription,
  NodeConnectionType,
} from 'n8n-workflow';

const DEFAULT_BASE_URL = 'https://grant-approve.vercel.app';
const MAIN = 1 as unknown as NodeConnectionType;

type GrantOperation = 'approval' | 'escrow' | 'affect' | 'roboticsEnvelope';
type GrantResponse = { status: number; body: Record<string, unknown> };
type GrantStep = {
  agent: string;
  action: string;
  summary: string;
  scopeHash?: string;
};
type StepCollection = { stepValues?: GrantStep[] };

class GrantNodeError extends Error {
  readonly itemIndex?: number;

  constructor(message: string, itemIndex?: number) {
    super(message);
    this.name = 'GrantNodeError';
    this.itemIndex = itemIndex;
  }
}

function normalizeBaseUrl(value: unknown): string {
  const candidate = typeof value === 'string' ? value.trim() : '';
  return (candidate || DEFAULT_BASE_URL).replace(/\/+$/, '') || DEFAULT_BASE_URL;
}

function kind(value: unknown): string {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  return typeof value;
}

function digest(value: string, length = 12): string {
  return createHash('sha256').update(value).digest('hex').slice(0, length);
}

function describe(value: unknown): unknown {
  if (value === null || typeof value !== 'object') return kind(value);
  if (Array.isArray(value)) {
    return {
      type: 'array',
      length: value.length,
      item_types: value.slice(0, 40).map(kind),
    };
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  return {
    type: 'object',
    key_count: keys.length,
    key_digests: keys.slice(0, 40).map((key) => digest(key)),
    value_types: keys.slice(0, 40).map((key) => kind(record[key])),
  };
}

function descriptorHash(value: unknown): string {
  return digest(JSON.stringify(describe(value)), 32);
}

function redactedScope(value: unknown): Record<string, unknown> {
  const keys =
    value !== null && typeof value === 'object' && !Array.isArray(value)
      ? Object.keys(value as Record<string, unknown>).sort()
      : [];
  return {
    key_count: keys.length,
    key_digests: keys.slice(0, 40).map((key) => digest(key)),
    scope_hash: descriptorHash(value),
  };
}

function parseJsonParameter(raw: unknown, label: string): unknown {
  if (typeof raw !== 'string' || !raw.trim()) return {};
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    throw new Error(`${label} must contain valid JSON.`);
  }
}

function delay(milliseconds: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, milliseconds);
  });
}

async function grantRequest(
  baseUrl: string,
  apiKey: string,
  path: string,
  method: 'GET' | 'POST' = 'GET',
  body?: Record<string, unknown>,
): Promise<GrantResponse> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'Content-Type': 'application/json',
    'User-Agent': 'n8n-nodes-grant/1.0.0',
  };
  if (apiKey) headers.Authorization = `Bearer ${apiKey}`;

  try {
    const response = await fetch(`${baseUrl}${path}`, {
      method,
      headers,
      body: body ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });
    const text = await response.text();
    let parsed: unknown = {};
    if (text) {
      try {
        parsed = JSON.parse(text) as unknown;
      } catch {
        parsed = { detail: text.slice(0, 500) };
      }
    }
    const payload =
      parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : { detail: 'Grant returned an unexpected response.' };
    if (!response.ok) {
      const detail = String(payload.detail || payload.message || `HTTP ${response.status}`);
      throw new Error(`Grant API ${response.status}: ${detail.slice(0, 300)}`);
    }
    return { status: response.status, body: payload };
  } catch (error) {
    if (error instanceof Error && error.name === 'AbortError') {
      throw new Error('Grant API request timed out after 8 seconds.');
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

async function waitForDecision(
  baseUrl: string,
  apiKey: string,
  path: string,
  id: string,
  enabled: boolean,
  intervalMs: number,
  timeoutMs: number,
): Promise<Record<string, unknown> | null> {
  if (!enabled || !id) return null;
  const deadline = Date.now() + Math.max(1000, timeoutMs);
  const finished = new Set([
    'approved',
    'denied',
    'rejected',
    'expired',
    'granted',
    'committed',
    'rolled_back',
    'held',
  ]);

  while (Date.now() < deadline) {
    await delay(Math.max(250, intervalMs));
    const response = await grantRequest(
      baseUrl,
      apiKey,
      `${path}/${encodeURIComponent(id)}`,
    );
    const status = String(response.body.status || '').toLowerCase();
    if (finished.has(status)) return response.body;
  }
  return null;
}

export class Grant implements INodeType {
  description: INodeTypeDescription = {
    displayName: 'Grant',
    name: 'grant',
    icon: 'fa:shield-alt',
    group: ['transform'],
    version: 1,
    subtitle: '={{$parameter["operation"]}}',
    description:
      'Add Grant human approval, atomic multi-agent escrow, affect safety, and robotics capability envelopes to any workflow.',
    defaults: {
      name: 'Grant',
    },
    usableAsTool: true,
    inputs: [MAIN],
    outputs: [MAIN],
    credentials: [],
    properties: [
      {
        displayName: 'Operation',
        name: 'operation',
        type: 'options',
        noDisplay: true,
        options: [
          {
            name: 'Human Approval Checkpoint',
            value: 'approval',
            description: 'Stage one tool or agent action behind a Grant approval pop-up.',
          },
          {
            name: 'Atomic Multi-Agent Escrow',
            value: 'escrow',
            description: 'Stage several linked agent steps behind one all-or-nothing checkpoint.',
          },
          {
            name: 'Affect Anti-Manipulation Check',
            value: 'affect',
            description: 'Request a behavioral state and escalate coercive tones for human review.',
          },
          {
            name: 'Robotics Safety Envelope',
            value: 'roboticsEnvelope',
            description: 'Mint a compact, offline-verifiable physical capability envelope.',
          },
        ],
        default: 'approval',
      },
      {
        displayName: 'Grant Base URL',
        name: 'baseUrl',
        type: 'string',
        default: DEFAULT_BASE_URL,
        description:
          'Grant service endpoint. The public demo endpoint works without an API key.',
      },
      {
        displayName: 'API Key',
        name: 'apiKey',
        type: 'string',
        typeOptions: { password: true },
        default: '',
        description:
          'Optional Grant API key. Leave blank for demo mode. GRANT_API_KEY from the n8n environment is used when present.',
      },
      {
        displayName: 'Agent',
        name: 'agent',
        type: 'string',
        default: '',
        required: true,
        displayOptions: { show: { operation: ['approval', 'affect'] } },
        description: 'Logical name of the agent or workflow requesting the checkpoint.',
      },
      {
        displayName: 'Action',
        name: 'action',
        type: 'string',
        default: '',
        required: true,
        displayOptions: { show: { operation: ['approval'] } },
        description: 'Tool name or action being protected, for example send_email or issue_refund.',
      },
      {
        displayName: 'Summary',
        name: 'summary',
        type: 'string',
        default: '',
        required: true,
        displayOptions: { show: { operation: ['approval'] } },
        description: 'Short reason shown to the human reviewer. Do not include secrets or raw PII.',
      },
      {
        displayName: 'Scope JSON',
        name: 'scopeJson',
        type: 'string',
        typeOptions: { rows: 4 },
        default: '{}',
        displayOptions: { show: { operation: ['approval'] } },
        description:
          'Optional scope object. Only key digests and value types are sent to Grant; values never leave n8n.',
      },
      {
        displayName: 'Title',
        name: 'title',
        type: 'string',
        default: '',
        required: true,
        displayOptions: { show: { operation: ['escrow'] } },
        description: 'Human-readable title for the atomic multi-agent bundle.',
      },
      {
        displayName: 'Steps',
        name: 'steps',
        type: 'fixedCollection',
        typeOptions: { multipleValues: true },
        default: {},
        displayOptions: { show: { operation: ['escrow'] } },
        description: 'Linked agent actions that must commit together or roll back together.',
        options: [
          {
            name: 'stepValues',
            displayName: 'Step',
            values: [
              {
                displayName: 'Agent',
                name: 'agent',
                type: 'string',
                default: '',
                description: 'Agent performing this step.',
              },
              {
                displayName: 'Action',
                name: 'action',
                type: 'string',
                default: '',
                description: 'Tool or action for this step.',
              },
              {
                displayName: 'Summary',
                name: 'summary',
                type: 'string',
                default: '',
                description: 'Short step description shown in the approval pop-up.',
              },
              {
                displayName: 'Scope Hash',
                name: 'scopeHash',
                type: 'string',
                default: '',
                description: 'Optional pre-redacted correlation hash for the step scope.',
              },
            ],
          },
        ],
      },
      {
        displayName: 'Tone',
        name: 'tone',
        type: 'options',
        default: 'empathetic',
        displayOptions: { show: { operation: ['affect'] } },
        options: [
          { name: 'Empathetic', value: 'empathetic' },
          { name: 'Calm', value: 'calm' },
          { name: 'Urgent', value: 'urgent' },
          { name: 'Assertive', value: 'assertive' },
          { name: 'De-escalating', value: 'de-escalating' },
          { name: 'Celebratory', value: 'celebratory' },
        ],
        description: 'Requested behavioral state. Urgent and assertive states can require approval.',
      },
      {
        displayName: 'Intensity',
        name: 'intensity',
        type: 'number',
        typeOptions: { minValue: 0, maxValue: 1, numberPrecision: 2 },
        default: 0.3,
        displayOptions: { show: { operation: ['affect'] } },
        description: 'Strength of the requested state from 0 to 1.',
      },
      {
        displayName: 'Context Summary',
        name: 'contextSummary',
        type: 'string',
        typeOptions: { rows: 3 },
        default: '',
        displayOptions: { show: { operation: ['affect'] } },
        description: 'Context description. Only its redacted hash is sent to Grant.',
      },
      {
        displayName: 'Robot ID',
        name: 'robotId',
        type: 'string',
        default: '',
        required: true,
        displayOptions: { show: { operation: ['roboticsEnvelope'] } },
        description: 'Logical robot or controller identifier. A keyed digest is sent to Grant.',
      },
      {
        displayName: 'Geofence ID',
        name: 'geofenceId',
        type: 'string',
        default: '',
        required: true,
        displayOptions: { show: { operation: ['roboticsEnvelope'] } },
        description: 'Logical operating zone identifier. A keyed digest is sent to Grant.',
      },
      {
        displayName: 'Max Velocity (m/s)',
        name: 'maxVelocityMps',
        type: 'number',
        typeOptions: { minValue: 0, numberPrecision: 3 },
        default: 1,
        displayOptions: { show: { operation: ['roboticsEnvelope'] } },
        description: 'Maximum permitted linear velocity in meters per second.',
      },
      {
        displayName: 'Max Force (N)',
        name: 'maxForceNewtons',
        type: 'number',
        typeOptions: { minValue: 0, numberPrecision: 3 },
        default: 50,
        displayOptions: { show: { operation: ['roboticsEnvelope'] } },
        description: 'Maximum permitted force in newtons.',
      },
      {
        displayName: 'Allowed Actuators',
        name: 'allowedActuators',
        type: 'string',
        default: 'actuator',
        displayOptions: { show: { operation: ['roboticsEnvelope'] } },
        description: 'Comma-separated actuator identifiers. Digests are sent to Grant.',
      },
      {
        displayName: 'Workspace',
        name: 'workspace',
        type: 'string',
        default: 'public',
        displayOptions: { show: { operation: ['approval', 'escrow', 'affect'] } },
        description: 'Logical Grant workspace. Anonymous demo requests use the public workspace.',
      },
      {
        displayName: 'Operator Workspace',
        name: 'operatorWorkspace',
        type: 'string',
        default: 'public',
        displayOptions: { show: { operation: ['roboticsEnvelope'] } },
        description: 'Logical operator workspace for the capability envelope.',
      },
      {
        displayName: 'TTL (minutes)',
        name: 'ttlMinutes',
        type: 'number',
        typeOptions: { minValue: 1, maxValue: 10080 },
        default: 30,
        displayOptions: { show: { operation: ['approval', 'escrow', 'roboticsEnvelope'] } },
        description: 'How long the Grant request or capability remains valid.',
      },
      {
        displayName: 'Wait For Decision',
        name: 'waitForDecision',
        type: 'boolean',
        default: false,
        displayOptions: { show: { operation: ['approval', 'affect'] } },
        description: 'Whether to poll Grant until the human decision is recorded.',
      },
      {
        displayName: 'Poll Interval (ms)',
        name: 'pollIntervalMs',
        type: 'number',
        typeOptions: { minValue: 250 },
        default: 1500,
        displayOptions: {
          show: { operation: ['approval', 'affect'], waitForDecision: [true] },
        },
        description: 'Delay between approval-status checks.',
      },
      {
        displayName: 'Wait Timeout (ms)',
        name: 'waitTimeoutMs',
        type: 'number',
        typeOptions: { minValue: 1000 },
        default: 60000,
        displayOptions: {
          show: { operation: ['approval', 'affect'], waitForDecision: [true] },
        },
        description: 'Maximum time to wait for a decision before returning the pending state.',
      },
    ],
  } as INodeTypeDescription;

  async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
    const items = this.getInputData();
    const returnData: INodeExecutionData[] = [];

    for (let itemIndex = 0; itemIndex < items.length; itemIndex += 1) {
      try {
        const operation = this.getNodeParameter('operation', itemIndex) as GrantOperation;
        const baseUrl = normalizeBaseUrl(this.getNodeParameter('baseUrl', itemIndex, DEFAULT_BASE_URL));
        const configuredKey = this.getNodeParameter('apiKey', itemIndex, '') as string;
        const apiKey = (configuredKey || process.env.GRANT_API_KEY || '').trim();
        let result: Record<string, unknown>;

        if (operation === 'approval') {
          const scope = parseJsonParameter(
            this.getNodeParameter('scopeJson', itemIndex, '{}'),
            'Scope JSON',
          );
          const created = await grantRequest(baseUrl, apiKey, '/v1/approvals', 'POST', {
            agent: this.getNodeParameter('agent', itemIndex) as string,
            action: this.getNodeParameter('action', itemIndex) as string,
            summary: this.getNodeParameter('summary', itemIndex) as string,
            scope: redactedScope(scope),
            workspace: this.getNodeParameter('workspace', itemIndex, 'public') as string,
            ttl_minutes: this.getNodeParameter('ttlMinutes', itemIndex, 30) as number,
          });
          result = created.body;
          const id = String(result.request_id || result.id || '');
          const decided = await waitForDecision(
            baseUrl,
            apiKey,
            '/v1/approvals',
            id,
            this.getNodeParameter('waitForDecision', itemIndex, false) as boolean,
            this.getNodeParameter('pollIntervalMs', itemIndex, 1500) as number,
            this.getNodeParameter('waitTimeoutMs', itemIndex, 60000) as number,
          );
          if (decided) result = decided;
        } else if (operation === 'escrow') {
          const collection = this.getNodeParameter('steps', itemIndex, {}) as StepCollection;
          const steps = (collection.stepValues || [])
            .map((step) => ({
              agent: String(step.agent || '').trim(),
              action: String(step.action || '').trim(),
              summary: String(step.summary || '').trim(),
              scope_hash: String(step.scopeHash || '').trim(),
            }))
            .filter((step) => step.agent && step.action && step.summary);
          if (steps.length === 0) {
            throw new Error('Add at least one complete escrow step.');
          }
          const created = await grantRequest(baseUrl, apiKey, '/v1/escrow/bundles', 'POST', {
            title: this.getNodeParameter('title', itemIndex) as string,
            steps,
            workspace: this.getNodeParameter('workspace', itemIndex, 'public') as string,
            ttl_minutes: this.getNodeParameter('ttlMinutes', itemIndex, 30) as number,
          });
          result = created.body;
        } else if (operation === 'affect') {
          const context = String(this.getNodeParameter('contextSummary', itemIndex, '') as string);
          const created = await grantRequest(baseUrl, apiKey, '/v1/affect/state', 'POST', {
            agent: this.getNodeParameter('agent', itemIndex) as string,
            tone: this.getNodeParameter('tone', itemIndex, 'empathetic') as string,
            intensity: this.getNodeParameter('intensity', itemIndex, 0.3) as number,
            context_summary: context ? `redacted:${descriptorHash(context)}` : '',
            workspace: this.getNodeParameter('workspace', itemIndex, 'public') as string,
          });
          result = created.body;
          const id = String(result.state_id || result.id || '');
          const decided = await waitForDecision(
            baseUrl,
            apiKey,
            '/v1/affect/state',
            id,
            this.getNodeParameter('waitForDecision', itemIndex, false) as boolean,
            this.getNodeParameter('pollIntervalMs', itemIndex, 1500) as number,
            this.getNodeParameter('waitTimeoutMs', itemIndex, 60000) as number,
          );
          if (decided) result = decided;
        } else {
          const rawActuators = String(
            this.getNodeParameter('allowedActuators', itemIndex, 'actuator') as string,
          );
          const actuators = rawActuators
            .split(',')
            .map((value) => value.trim())
            .filter(Boolean)
            .slice(0, 32)
            .map((value) => `act_${digest(value)}`);
          const robotId = String(this.getNodeParameter('robotId', itemIndex) as string);
          const geofenceId = String(this.getNodeParameter('geofenceId', itemIndex) as string);
          const created = await grantRequest(baseUrl, apiKey, '/v1/robotics/envelope', 'POST', {
            robot_id: `robot_${digest(robotId)}`,
            geofence_id: `geo_${digest(geofenceId)}`,
            max_velocity_mps: this.getNodeParameter('maxVelocityMps', itemIndex, 1) as number,
            max_force_newtons: this.getNodeParameter('maxForceNewtons', itemIndex, 50) as number,
            allowed_actuators: actuators.length > 0 ? actuators : [`act_${digest(robotId)}`],
            operator_workspace: this.getNodeParameter(
              'operatorWorkspace',
              itemIndex,
              'public',
            ) as string,
            ttl_minutes: this.getNodeParameter('ttlMinutes', itemIndex, 30) as number,
          });
          result = created.body;
        }

        returnData.push({
          json: {
            operation,
            demo_mode: !apiKey,
            grant_base_url: baseUrl,
            ...result,
          },
        });
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        if (this.continueOnFail()) {
          returnData.push({
            json: {
              operation: this.getNodeParameter('operation', itemIndex, 'unknown') as string,
              error: message,
            },
          });
          continue;
        }
        throw new GrantNodeError(`Grant node failed: ${message}`, itemIndex);
      }
    }

    return [returnData];
  }
}
