// ELK's published generic indexes optional children under TypeScript strict mode.
// Declare the subset of the bundled worker interface used by the CFG layout.
interface ElkPoint {
  x: number;
  y: number;
}

interface ElkSection {
  startPoint: ElkPoint;
  bendPoints?: ElkPoint[];
  endPoint: ElkPoint;
}

interface ElkEdge {
  id: string;
  sources: string[];
  targets: string[];
  sections?: ElkSection[];
}

export interface ElkNode {
  id: string;
  x?: number;
  y?: number;
  width?: number;
  height?: number;
  children?: ElkNode[];
  edges?: ElkEdge[];
  layoutOptions?: Record<string, string>;
}

export default class ELK {
  constructor(options?: { algorithms: string[] });
  layout(node: ElkNode): Promise<ElkNode>;
}
