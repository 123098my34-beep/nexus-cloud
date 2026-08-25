/**
 * Nexus Cloud Client SDK (@nexus-cloud/sdk)
 * Unified interface for Authentication, Database Queries, Realtime Streams & Edge Functions.
 */

export interface NexusClientOptions {
  apiKey?: string;
  token?: string;
  tenantId: string;
  endpointUrl?: string;
  branch?: string;
}

export interface QueryResult<T = any> {
  data: T[] | null;
  error: Error | null;
  executionTimeMs: number;
  rowCount: number;
}

export interface FunctionResult<T = any> {
  data: T | null;
  error: Error | null;
  tierUsed: string;
  executionTimeMs: number;
}

export class QueryBuilder<T = any> {
  private _table: string;
  private _tenantId: string;
  private _branch: string;
  private _endpointUrl: string;
  private _apiKey?: string;
  private _token?: string;
  private _filters: string[] = [];

  constructor(table: string, options: NexusClientOptions) {
    this._table = table;
    this._tenantId = options.tenantId;
    this._branch = options.branch || 'main';
    this._endpointUrl = options.endpointUrl || 'http://localhost:8080';
    this._apiKey = options.apiKey;
    this._token = options.token;
  }

  select(columns: string = '*'): this {
    return this;
  }

  eq(column: string, value: any): this {
    const formattedVal = typeof value === 'string' ? `'${value.replace(/'/g, "''")}'` : value;
    this._filters.push(`${column} = ${formattedVal}`);
    return this;
  }

  async execute(): Promise<QueryResult<T>> {
    let sql = `SELECT * FROM ${this._table}`;
    if (this._filters.length > 0) {
      sql += ` WHERE ${this._filters.join(' AND ')}`;
    }
    sql += ';';

    const startT = performance.now();
    try {
      const res = await fetch(`${this._endpointUrl}/api/v1/sql`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(this._apiKey ? { 'Authorization': `Bearer ${this._apiKey}` } : {}),
          ...(this._token ? { 'X-Nexus-Token': this._token } : {})
        },
        body: JSON.stringify({
          tenant_id: this._tenantId,
          branch: this._branch,
          sql: sql
        })
      });

      const json = await res.json();
      if (!res.ok) {
        return { data: null, error: new Error(json.error || 'SQL Query failed'), executionTimeMs: performance.now() - startT, rowCount: 0 };
      }

      return {
        data: json.rows,
        error: null,
        executionTimeMs: json.execution_time_ms || (performance.now() - startT),
        rowCount: json.row_count || json.rows.length
      };
    } catch (err: any) {
      return { data: null, error: err, executionTimeMs: performance.now() - startT, rowCount: 0 };
    }
  }

  async insert(record: Partial<T>): Promise<QueryResult<T>> {
    const keys = Object.keys(record);
    const values = keys.map(k => {
      const v = (record as any)[k];
      return typeof v === 'string' ? `'${v.replace(/'/g, "''")}'` : v;
    });

    const sql = `INSERT INTO ${this._table} (${keys.join(', ')}) VALUES (${values.join(', ')});`;
    const startT = performance.now();
    try {
      const res = await fetch(`${this._endpointUrl}/api/v1/sql`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(this._apiKey ? { 'Authorization': `Bearer ${this._apiKey}` } : {})
        },
        body: JSON.stringify({
          tenant_id: this._tenantId,
          branch: this._branch,
          sql: sql
        })
      });

      const json = await res.json();
      if (!res.ok) {
        return { data: null, error: new Error(json.error || 'Insert failed'), executionTimeMs: performance.now() - startT, rowCount: 0 };
      }

      return { data: [record as T], error: null, executionTimeMs: performance.now() - startT, rowCount: 1 };
    } catch (err: any) {
      return { data: null, error: err, executionTimeMs: performance.now() - startT, rowCount: 0 };
    }
  }
}

export class FunctionsClient {
  private _options: NexusClientOptions;

  constructor(options: NexusClientOptions) {
    this._options = options;
  }

  async invoke<T = any>(functionName: string, payload: Record<string, any> = {}): Promise<FunctionResult<T>> {
    const startT = performance.now();
    try {
      const endpoint = this._options.endpointUrl || 'http://localhost:8080';
      const res = await fetch(`${endpoint}/api/v1/functions/invoke`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tenant_id: this._options.tenantId,
          function_name: functionName,
          payload: payload
        })
      });

      const json = await res.json();
      if (!res.ok) {
        return { data: null, error: new Error(json.error || 'Invocation failed'), tierUsed: json.tier || 'UNKNOWN', executionTimeMs: performance.now() - startT };
      }

      return {
        data: json.result as T,
        error: null,
        tierUsed: json.tier,
        executionTimeMs: json.execution_time_ms
      };
    } catch (err: any) {
      return { data: null, error: err, tierUsed: 'UNKNOWN', executionTimeMs: performance.now() - startT };
    }
  }
}

export class AuthClient {
  private _options: NexusClientOptions;

  constructor(options: NexusClientOptions) {
    this._options = options;
  }

  async createPasskeyChallenge(userId: string): Promise<string> {
    const endpoint = this._options.endpointUrl || 'http://localhost:8080';
    const res = await fetch(`${endpoint}/api/v1/auth/passkey/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tenant_id: this._options.tenantId, user_id: userId })
    });
    const json = await res.json();
    return json.challenge;
  }

  async issueToken(userId: string, role: string = 'member'): Promise<string> {
    const endpoint = this._options.endpointUrl || 'http://localhost:8080';
    const res = await fetch(`${endpoint}/api/v1/auth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tenant_id: this._options.tenantId, user_id: userId, role: role })
    });
    const json = await res.json();
    return json.token;
  }
}

export class NexusClient {
  readonly auth: AuthClient;
  readonly functions: FunctionsClient;
  private _options: NexusClientOptions;

  constructor(options: NexusClientOptions) {
    this._options = options;
    this.auth = new AuthClient(options);
    this.functions = new FunctionsClient(options);
  }

  from<T = any>(table: string): QueryBuilder<T> {
    return new QueryBuilder<T>(table, this._options);
  }
}

export function createClient(options: NexusClientOptions): NexusClient {
  return new NexusClient(options);
}
