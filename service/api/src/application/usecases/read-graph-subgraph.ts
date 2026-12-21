import type { RegistryService } from '../../../../registry/application/ports/registry-service.js';
import type { GraphSubgraphInput, GraphSubgraphOutput } from '../../contracts/graph/subgraph.js';

export class ReadGraphSubgraphUseCase {
  constructor(private readonly registry: Pick<RegistryService, 'getGraphSubgraph'>) {}

  async execute(input: GraphSubgraphInput): Promise<GraphSubgraphOutput | null> {
    return await this.registry.getGraphSubgraph(input);
  }
}
