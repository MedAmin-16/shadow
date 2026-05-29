/**
 * agentGraph.ts
 *
 * A LangGraph-style StateGraph implementation for Node.js/TypeScript.
 * Supports: typed state, named nodes, conditional edges, and cycles.
 *
 * API mirrors LangGraph's StateGraph conceptually:
 *   const graph = new StateGraph<MyState>();
 *   graph.addNode("supervisor", supervisorFn);
 *   graph.addConditionalEdges("supervisor", routerFn, { recon: "recon_worker", end: "__end__" });
 *   graph.setEntryPoint("supervisor");
 *   await graph.compile().invoke(initialState);
 */

export const END = "__end__" as const;

export type NodeName = string;
export type NodeFn<S> = (state: S) => Promise<Partial<S>>;
export type RouterFn<S> = (state: S) => string;

interface ConditionalEdge<S> {
  router: RouterFn<S>;
  map: Record<string, NodeName>;
}

interface GraphOptions {
  maxIterations?: number;
  onStateUpdate?: (state: any, node: string) => void;
}

export class StateGraph<S extends Record<string, any>> {
  private nodes = new Map<NodeName, NodeFn<S>>();
  private edges = new Map<NodeName, NodeName>();
  private conditionalEdges = new Map<NodeName, ConditionalEdge<S>>();
  private entryPoint: NodeName | null = null;

  addNode(name: NodeName, fn: NodeFn<S>): this {
    this.nodes.set(name, fn);
    return this;
  }

  addEdge(from: NodeName, to: NodeName): this {
    this.edges.set(from, to);
    return this;
  }

  addConditionalEdges(
    from: NodeName,
    router: RouterFn<S>,
    map: Record<string, NodeName>
  ): this {
    this.conditionalEdges.set(from, { router, map });
    return this;
  }

  setEntryPoint(name: NodeName): this {
    this.entryPoint = name;
    return this;
  }

  compile(options: GraphOptions = {}) {
    const { maxIterations = 50, onStateUpdate } = options;
    const nodes = this.nodes;
    const edges = this.edges;
    const conditionalEdges = this.conditionalEdges;
    const entryPoint = this.entryPoint;

    return {
      invoke: async (initialState: S): Promise<S> => {
        if (!entryPoint) throw new Error("StateGraph: no entry point set");

        let state: S = { ...initialState };
        let currentNode: NodeName = entryPoint;
        let iter = 0;

        while (currentNode !== END && iter < maxIterations) {
          iter++;
          const nodeFn = nodes.get(currentNode);
          if (!nodeFn) throw new Error(`StateGraph: unknown node "${currentNode}"`);

          // Execute node — merges returned partial state
          const patch = await nodeFn(state);
          state = { ...state, ...patch, _currentNode: currentNode, _iter: iter };

          onStateUpdate?.(state, currentNode);

          // Determine next node
          let nextNode: NodeName | undefined;

          if (conditionalEdges.has(currentNode)) {
            const { router, map } = conditionalEdges.get(currentNode)!;
            const routeKey = router(state);
            nextNode = map[routeKey];
            if (!nextNode) throw new Error(`StateGraph: router returned unknown key "${routeKey}" from "${currentNode}"`);
          } else if (edges.has(currentNode)) {
            nextNode = edges.get(currentNode)!;
          } else {
            // No outgoing edge — treat as end
            break;
          }

          currentNode = nextNode;
        }

        if (iter >= maxIterations) {
          console.warn(`[AgentGraph] Max iterations (${maxIterations}) reached — force-terminating`);
        }

        return state;
      },
    };
  }
}
