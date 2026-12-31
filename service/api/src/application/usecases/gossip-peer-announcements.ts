import type { RegistryService } from '../../../../registry/application/ports/registry-service.js';

export class CreateGossipPeerAnnouncementUseCase {
  constructor(private readonly registry: RegistryService) {}

  async execute(
    input: {
      log_id: string;
      tiles_base_url: string;
      witness_ids?: string[];
      valid_from: string;
      valid_until: string;
      sequence: number;
      signature: { key_ref: string; algorithm: string; signature: string };
    },
    actor: string,
  ) {
    return await this.registry.createGossipPeerAnnouncement({
      ...input,
      recorded_by: actor,
    });
  }
}

export class ListGossipPeerAnnouncementsUseCase {
  constructor(private readonly registry: RegistryService) {}

  async execute(input?: { log_id?: string; active_only?: boolean }) {
    return await this.registry.listGossipPeerAnnouncements(input);
  }
}
