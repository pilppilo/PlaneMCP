type Json = Record<string, any>;
type Forward = (body?: Json) => Promise<Response>;

const OPEN_STATES = /^stateGroup\s+IN\s+openStates\(\)$/i;
const CURSOR_PREFIX = "plane-compat:";

async function readMessage(response: Response): Promise<Json | undefined> {
  try {
    if (response.headers.get("content-type")?.includes("text/event-stream")) {
      const stream = await response.text();
      for (const event of stream.split(/\r?\n\r?\n/)) {
        const data = event.split(/\r?\n/).filter(line => line.startsWith("data:"));
        if (data.length) {
          const message = JSON.parse(data.map(line => line.slice(5).trimStart()).join("\n"));
          if ("result" in message || "error" in message) return message;
        }
      }
    } else {
      return await response.json<Json>();
    }
  } catch {
    return undefined;
  }
}

function toolData(message?: Json): Json | undefined {
  const result = message?.result;
  if (!result || result.isError) return undefined;
  if (result.structuredContent) return result.structuredContent;
  try {
    return JSON.parse(result.content.find((item: Json) => item.type === "text").text);
  } catch {
    return undefined;
  }
}

function reply(response: Response, message: Json): Response {
  const headers = new Headers(response.headers);
  headers.delete("content-length");
  headers.delete("content-encoding");
  headers.set("content-type", "application/json");
  return new Response(JSON.stringify(message), { headers });
}

export async function forwardPlaneMcp(request: Request, forward: Forward): Promise<Response> {
  const body = request.method === "POST" ? await request.clone().json<Json>().catch(() => undefined) : undefined;
  const args = body?.params?.arguments;
  const listing = body?.method === "tools/call" && body.params.name === "workitem" && args?.action === "list";
  const discovery = body?.method === "tools/list";
  if (!body || (!listing && !discovery) || !("id" in body)) return forward();

  const workspaceCursor = typeof args?.cursor === "string" && args.cursor.startsWith(CURSOR_PREFIX);
  const response = await forward(workspaceCursor ? { ...body, params: { ...body.params, arguments: { ...args, cursor: undefined } } } : undefined);
  const message = await readMessage(response.clone());
  if (discovery) {
    const tool = message?.result?.tools?.find((item: Json) => item.name === "workitem");
    if (!tool || !message) return response;
    tool.description += "\nOn Plane editions without PQL, use project-scoped list calls without PQL. For open items, resolve state IDs with the state tool and exclude completed and cancelled groups. Follow next_cursor while next_page_results is true.";
    return reply(response, message);
  }

  const error = toolData(message)?.error ?? message?.result?.content?.[0]?.text ?? message?.error?.message ?? "";
  const unsupported = typeof error === "string" && /PQL and structured filters are not supported/i.test(error);
  const missingRoute = response.status === 404 || (typeof error === "string" && /HTTP 404/i.test(error));
  const openOnly = typeof args.pql === "string" && OPEN_STATES.test(args.pql.trim());
  const workspace = !args.project_id && (missingRoute || workspaceCursor || (unsupported && openOnly));
  if ((!workspace && !(unsupported && openOnly)) || (args.pql && !openOnly)) return response;

  async function call(name: string, parameters: Json): Promise<Json> {
    const result = await forward({ jsonrpc: "2.0", id: crypto.randomUUID(), method: "tools/call", params: { name, arguments: parameters } });
    const data = toolData(await readMessage(result));
    if (!result.ok || !data || data.error || !Array.isArray(data.results)) throw new Error(`Plane ${name} list failed`);
    return data;
  }

  async function all(name: string, parameters: Json): Promise<Json[]> {
    const results: Json[] = [];
    const seen = new Set<string>();
    let cursor: string | undefined;
    for (;;) {
      const page = await call(name, { ...parameters, cursor });
      results.push(...page.results);
      if (!page.next_page_results) return results;
      cursor = page.next_cursor;
      if (!cursor || seen.has(cursor)) throw new Error("Invalid Plane pagination cursor");
      seen.add(cursor);
    }
  }

  try {
    const { pql, ...params } = args;
    const fields = typeof params.fields === "string" ? params.fields.split(",").map((field: string) => field.trim()) : undefined;
    const needsState = openOnly && fields && !fields.includes("state");
    if (needsState) params.fields = [...fields, "state"].join(",");

    async function filter(projectId: string, items: Json[]): Promise<Json[]> {
      if (!openOnly || !items.length) return items;
      const states = await all("state", { action: "list", project_id: projectId });
      const groups = new Map(states.map(state => [state.id, state.group]));
      return items.filter(item => {
        const stateId = typeof item.state === "object" ? item.state?.id : item.state;
        const group = groups.get(stateId);
        if (typeof group !== "string") throw new Error("Unable to resolve Plane work item state");
        if (needsState) delete item.state;
        return group !== "completed" && group !== "cancelled";
      });
    }

    let page: Json;
    if (workspace) {
      if (args.order_by || (args.cursor && !workspaceCursor)) throw new Error("Use a project ID for ordered lists or native Plane cursors");
      const projects = await all("project", { action: "list" });
      const [projectIndex, projectCursor] = workspaceCursor
        ? JSON.parse(args.cursor.slice(CURSOR_PREFIX.length))
        : [0, undefined];
      if (!Number.isSafeInteger(projectIndex) || projectIndex < 0 ||
          (projectCursor != null && typeof projectCursor !== "string")) throw new Error("Invalid workspace cursor");
      const project = projects[projectIndex];
      page = project ? await call("workitem", { ...params, project_id: project.id, cursor: projectCursor ?? undefined }) : { results: [] };
      if (project) page.results = await filter(project.id, page.results);
      const next = page.next_page_results
        ? [projectIndex, page.next_cursor]
        : [projectIndex + 1, null];
      page = {
        results: page.results,
        count: page.results.length,
        next_page_results: next[0] < projects.length,
        next_cursor: next[0] < projects.length ? CURSOR_PREFIX + JSON.stringify(next) : null,
      };
    } else {
      page = await call("workitem", params);
      page.results = await filter(params.project_id, page.results);
      page.count = page.results.length;
      delete page.total_count;
      delete page.total_results;
      delete page.total_pages;
    }
    return reply(response, { jsonrpc: "2.0", id: body.id, result: { content: [{ type: "text", text: JSON.stringify(page) }] } });
  } catch (error) {
    const detail = error instanceof Error ? error.message : "Plane listing failed";
    return reply(response, { jsonrpc: "2.0", id: body.id, result: { isError: true, content: [{ type: "text", text: `${detail}. Try listing a specific project without PQL.` }] } });
  }
}
