import { createHash, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, mkdir, open, readFile, rename, rm, rmdir, unlink, writeFile } from 'node:fs/promises';
import { dirname, join, relative, resolve, sep } from 'node:path';

export type TufFileTransactionEntry = {
  target: string;
  temp: string;
  backup: string;
  had_existing: boolean;
};

export type TufFileTransactionJournal = {
  version: 1;
  kind: 'file_replace';
  transaction_id: string;
  status: 'prepared' | 'committed';
  entries: TufFileTransactionEntry[];
  /** Parent directories created for nested outputs (removed on rollback when empty). */
  created_dirs?: string[];
};

export type TufInstallPruneTransactionMove = {
  target_path: string;
  file_path: string;
  backup_path: string;
};

export type TufInstallPruneTransactionJournal = {
  version: 1;
  kind: 'install_prune';
  transaction_id: string;
  status: 'prepared' | 'committed';
  state: {
    target: string;
    temp: string;
    backup: string;
  };
  moves: TufInstallPruneTransactionMove[];
};

export type TufTransactionRecoveryResult = {
  status: 'none' | 'rolled_back' | 'rolled_forward';
};

const JOURNAL_VERSION = 1;

export function tufFileTransactionJournalPath(paths: string[]): string {
  const resolved = [...new Set(paths.map((value) => resolve(value)))].sort();
  if (resolved.length === 0 || !resolved[0]) {
    throw new Error('TUF file transaction requires at least one target path.');
  }
  const digest = createHash('sha256')
    .update(resolved.join('\n'), 'utf8')
    .digest('hex')
    .slice(0, 32);
  return join(dirname(resolved[0]), `.signet-tuf-txn-${digest}.json`);
}

export function tufPruneTransactionJournalPath(installStatePath: string): string {
  return `${resolve(installStatePath)}.tuf-prune-transaction.json`;
}

async function syncDirectoryBestEffort(directory: string): Promise<void> {
  try {
    const handle = await open(directory, constants.O_RDONLY);
    try {
      await handle.sync();
    } finally {
      await handle.close();
    }
  } catch {
    // Directory fsync is not available on every platform/filesystem; the
    // journal rename remains the ordering point where supported.
  }
}

async function writeJsonDurable(filePath: string, value: unknown): Promise<void> {
  const tempPath = `${filePath}.${randomUUID()}.tmp`;
  const bytes = Buffer.from(JSON.stringify(value), 'utf8');
  try {
    const handle = await open(tempPath, 'wx');
    try {
      await handle.writeFile(bytes);
      await handle.sync();
    } finally {
      await handle.close();
    }
    await rename(tempPath, filePath);
  } catch (error) {
    await rm(tempPath, { force: true }).catch(() => undefined);
    throw error;
  }
  await syncDirectoryBestEffort(dirname(filePath));
}

export async function removeTufTransactionJournal(journalPath: string): Promise<void> {
  try {
    await unlink(journalPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
  }
  await syncDirectoryBestEffort(dirname(journalPath));
}

async function pathExists(filePath: string): Promise<boolean> {
  try {
    await lstat(filePath);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return false;
    throw error;
  }
}

async function readJournalFile(filePath: string): Promise<unknown | null> {
  try {
    return JSON.parse(await readFile(filePath, 'utf8')) as unknown;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(`Unable to read TUF transaction journal ${filePath}: ${detail}`, {
      cause: error,
    });
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseFileTransactionJournal(
  raw: unknown,
  journalPath: string,
): TufFileTransactionJournal {
  if (!isRecord(raw)) {
    throw new Error(`Invalid TUF file transaction journal ${journalPath}: expected an object.`);
  }
  if (
    raw['version'] !== JOURNAL_VERSION ||
    raw['kind'] !== 'file_replace' ||
    typeof raw['transaction_id'] !== 'string' ||
    raw['transaction_id'].length === 0 ||
    (raw['status'] !== 'prepared' && raw['status'] !== 'committed') ||
    !Array.isArray(raw['entries']) ||
    raw['entries'].length === 0
  ) {
    throw new Error(`Invalid TUF file transaction journal ${journalPath}: unsupported shape.`);
  }
  const seenTargets = new Set<string>();
  const seenTemps = new Set<string>();
  const seenBackups = new Set<string>();
  const entries: TufFileTransactionEntry[] = [];
  for (const item of raw['entries']) {
    if (
      !isRecord(item) ||
      typeof item['target'] !== 'string' ||
      item['target'].length === 0 ||
      typeof item['temp'] !== 'string' ||
      item['temp'].length === 0 ||
      typeof item['backup'] !== 'string' ||
      item['backup'].length === 0 ||
      typeof item['had_existing'] !== 'boolean'
    ) {
      throw new Error(
        `Invalid TUF file transaction journal ${journalPath}: malformed entry.`,
      );
    }
    const target = resolve(item['target']);
    const temp = resolve(item['temp']);
    const backup = resolve(item['backup']);
    if (
      seenTargets.has(target) ||
      seenTemps.has(temp) ||
      seenBackups.has(backup) ||
      target === temp ||
      target === backup ||
      temp === backup
    ) {
      throw new Error(
        `Invalid TUF file transaction journal ${journalPath}: duplicate or colliding paths.`,
      );
    }
    seenTargets.add(target);
    seenTemps.add(temp);
    seenBackups.add(backup);
    entries.push({
      target,
      temp,
      backup,
      had_existing: item['had_existing'],
    });
  }
  const createdDirs: string[] = [];
  if (raw['created_dirs'] !== undefined) {
    if (!Array.isArray(raw['created_dirs'])) {
      throw new Error(
        `Invalid TUF file transaction journal ${journalPath}: created_dirs must be an array.`,
      );
    }
    for (const item of raw['created_dirs']) {
      if (typeof item !== 'string' || item.length === 0) {
        throw new Error(
          `Invalid TUF file transaction journal ${journalPath}: malformed created_dirs entry.`,
        );
      }
      const dir = resolve(item);
      if (createdDirs.includes(dir)) {
        throw new Error(
          `Invalid TUF file transaction journal ${journalPath}: duplicate created_dirs entry.`,
        );
      }
      const isStrictAncestorOfTarget = entries.some((entry) => {
        const prefix = dir.endsWith(sep) ? dir : `${dir}${sep}`;
        return entry.target !== dir && entry.target.startsWith(prefix);
      });
      if (dir === dirname(dir) || !isStrictAncestorOfTarget) {
        throw new Error(
          `Invalid TUF file transaction journal ${journalPath}: created_dirs entry must be an ancestor directory of a transaction target.`,
        );
      }
      createdDirs.push(dir);
    }
  }
  return {
    version: 1,
    kind: 'file_replace',
    transaction_id: raw['transaction_id'],
    status: raw['status'],
    entries,
    ...(createdDirs.length > 0 ? { created_dirs: createdDirs } : {}),
  };
}

export async function recoverTufFileTransaction(
  journalPath: string,
  options?: { expectedTargets?: string[] },
): Promise<TufTransactionRecoveryResult> {
  const raw = await readJournalFile(journalPath);
  if (raw === null) return { status: 'none' };
  const journal = parseFileTransactionJournal(raw, journalPath);
  if (options?.expectedTargets) {
    const expected = new Set(options.expectedTargets.map((value) => resolve(value)));
    const recorded = new Set(journal.entries.map((entry) => entry.target));
    if (
      expected.size !== recorded.size ||
      [...expected].some((value) => !recorded.has(value))
    ) {
      throw new Error(
        `TUF transaction journal ${journalPath} does not match the requested target paths.`,
      );
    }
  }
  const errors: string[] = [];
  if (journal.status === 'prepared') {
    for (const entry of journal.entries) {
      try {
        const backupExists = await pathExists(entry.backup);
        if (backupExists) {
          if (await pathExists(entry.target)) {
            await rm(entry.target, { force: true });
          }
          await rename(entry.backup, entry.target);
        } else if (!entry.had_existing) {
          if (await pathExists(entry.target)) {
            await rm(entry.target, { force: true });
          }
        } else if (!(await pathExists(entry.target))) {
          throw new Error(
            `original target and backup are both missing for ${entry.target}`,
          );
        }
        if (await pathExists(entry.temp)) {
          await rm(entry.temp, { force: true });
        }
      } catch (error) {
        errors.push(error instanceof Error ? error.message : String(error));
      }
    }
    if (errors.length > 0) {
      throw new Error(
        `Unable to roll back TUF file transaction ${journalPath}: ${errors.join('; ')}`,
      );
    }
    await removeTufTransactionJournal(journalPath);
    for (const dir of [...(journal.created_dirs ?? [])].reverse()) {
      try {
        await rmdir(dir);
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code;
        if (code === 'ENOENT' || code === 'ENOTEMPTY' || code === 'EEXIST') continue;
        errors.push(error instanceof Error ? error.message : String(error));
      }
    }
    if (errors.length > 0) {
      throw new Error(
        `Unable to roll back TUF file transaction ${journalPath}: ${errors.join('; ')}`,
      );
    }
    return { status: 'rolled_back' };
  }
  for (const entry of journal.entries) {
    try {
      if (!(await pathExists(entry.target))) {
        throw new Error(`committed target is missing: ${entry.target}`);
      }
      if (await pathExists(entry.backup)) {
        await rm(entry.backup, { force: true });
      }
      if (await pathExists(entry.temp)) {
        await rm(entry.temp, { force: true });
      }
    } catch (error) {
      errors.push(error instanceof Error ? error.message : String(error));
    }
  }
  if (errors.length > 0) {
    throw new Error(
      `Unable to finish committed TUF file transaction ${journalPath}: ${errors.join('; ')}`,
    );
  }
  await removeTufTransactionJournal(journalPath);
  return { status: 'rolled_forward' };
}

export async function writeTufFilesAtomically(
  files: Array<{
    path: string;
    bytes: Uint8Array;
    /** Create missing parent directories below parent_root (rejecting symlink/non-directory parents). */
    create_parent_dirs?: boolean;
    parent_root?: string;
  }>,
): Promise<void> {
  if (files.length === 0) return;
  const resolvedFiles = files.map((file) => ({
    ...file,
    target: resolve(file.path),
  }));
  const seenPaths = new Set<string>();
  for (const file of resolvedFiles) {
    const key = file.target.toLowerCase();
    if (seenPaths.has(key)) {
      throw new Error(`Refusing to write the same TUF output path more than once: ${file.path}`);
    }
    seenPaths.add(key);
  }
  for (const file of resolvedFiles) {
    let ancestor = dirname(file.target);
    while (ancestor !== dirname(ancestor)) {
      if (seenPaths.has(ancestor.toLowerCase())) {
        throw new Error(
          `Refusing to write TUF output path ${file.path}: case-insensitive file/directory collision with ${ancestor}.`,
        );
      }
      ancestor = dirname(ancestor);
    }
  }
  const plannedRootCreates = new Set<string>();
  const plannedDirs: string[] = [];
  const plannedDirSet = new Set<string>();
  for (const file of resolvedFiles) {
    if (!file.create_parent_dirs) continue;
    if (!file.parent_root) {
      throw new Error(`Refusing to create parent directories without parent_root for ${file.path}.`);
    }
    const root = resolve(file.parent_root);
    const rel = relative(root, file.target);
    if (rel === '' || rel.startsWith('..') || rel.startsWith(`..${sep}`) || rel.includes(`..${sep}`)) {
      throw new Error(`Refusing to write TUF output outside parent root: ${file.path}`);
    }
    let rootExists = true;
    let rootStats;
    try {
      rootStats = await lstat(root);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      rootExists = false;
    }
    if (rootExists) {
      if (rootStats!.isSymbolicLink() || !rootStats!.isDirectory()) {
        throw new Error(`Refusing TUF output parent root that is not a real directory: ${root}`);
      }
    } else {
      plannedRootCreates.add(root);
    }
    const segments = rel.split(sep);
    if (segments.length < 2) continue;
    let current = root;
    let missingStarted = !rootExists;
    for (const segment of segments.slice(0, -1)) {
      current = join(current, segment);
      if (missingStarted) {
        if (!plannedDirSet.has(current)) {
          plannedDirSet.add(current);
          plannedDirs.push(current);
        }
        continue;
      }
      let stats;
      try {
        stats = await lstat(current);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
        stats = undefined;
      }
      if (stats === undefined) {
        missingStarted = true;
        if (!plannedDirSet.has(current)) {
          plannedDirSet.add(current);
          plannedDirs.push(current);
        }
      } else if (stats.isSymbolicLink() || !stats.isDirectory()) {
        throw new Error(
          `Refusing to write TUF target through non-directory or symbolic-link parent: ${current}`,
        );
      }
    }
  }
  const journalPath = tufFileTransactionJournalPath(resolvedFiles.map((file) => file.target));
  await recoverTufFileTransaction(journalPath, {
    expectedTargets: resolvedFiles.map((file) => file.target),
  });
  const createdDirs: string[] = [];
  const cleanupCreatedDirs = async (): Promise<void> => {
    for (const dir of [...createdDirs].reverse()) {
      await rmdir(dir).catch((error) => {
        const code = (error as NodeJS.ErrnoException).code;
        if (code === 'ENOENT' || code === 'ENOTEMPTY' || code === 'EEXIST') return;
      });
    }
  };
  try {
    for (const root of plannedRootCreates) {
      await mkdir(root, { recursive: true });
    }
    for (const dir of plannedDirs) {
      await mkdir(dir);
      createdDirs.push(dir);
    }
    const existingByTarget = new Map<string, boolean>();
    for (const file of resolvedFiles) {
      let existing;
      try {
        existing = await lstat(file.target);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      }
      if (existing !== undefined && !existing.isFile() && !existing.isSymbolicLink()) {
        throw new Error(`Refusing to replace non-file TUF output path: ${file.path}`);
      }
      existingByTarget.set(file.target, existing !== undefined);
    }
    const entries: TufFileTransactionEntry[] = [];
    try {
      for (const file of resolvedFiles) {
        const target = file.target;
        const temp = `${target}.${randomUUID()}.tmp`;
        try {
          await writeFile(temp, file.bytes, { flag: 'wx' });
        } catch (error) {
          const detail = error instanceof Error ? error.message : String(error);
          throw new Error(`Unable to write TUF file ${file.path}: ${detail}`, { cause: error });
        }
        entries.push({
          target,
          temp,
          backup: `${target}.${randomUUID()}.bak`,
          had_existing: existingByTarget.get(target) ?? false,
        });
      }
    } catch (error) {
      for (const item of entries) {
        await rm(item.temp, { force: true }).catch(() => {
          // Best-effort temp cleanup; the write failure is authoritative.
        });
      }
      throw error;
    }
    const preparedJournal: TufFileTransactionJournal = {
      version: 1,
      kind: 'file_replace',
      transaction_id: randomUUID(),
      status: 'prepared',
      entries,
      ...(createdDirs.length > 0 ? { created_dirs: createdDirs } : {}),
    };
    try {
      await writeJsonDurable(journalPath, preparedJournal);
    } catch (error) {
      for (const item of entries) {
        await rm(item.temp, { force: true }).catch(() => undefined);
      }
      await cleanupCreatedDirs();
      const detail = error instanceof Error ? error.message : String(error);
      throw new Error(`Unable to commit TUF output files: ${detail}`, { cause: error });
    }
    try {
      for (const entry of entries) {
        if (entry.had_existing) {
          await rename(entry.target, entry.backup);
        }
        await rename(entry.temp, entry.target);
      }
      await writeJsonDurable(journalPath, {
        ...preparedJournal,
        status: 'committed',
      } satisfies TufFileTransactionJournal);
    } catch (error) {
      let rollbackError: unknown;
      try {
        await recoverTufFileTransaction(journalPath);
      } catch (recoveryError) {
        rollbackError = recoveryError;
      }
      const detail = error instanceof Error ? error.message : String(error);
      const rollbackDetail =
        rollbackError === undefined
          ? detail
          : `${detail}; rollback failed: ${
              rollbackError instanceof Error ? rollbackError.message : String(rollbackError)
            }`;
      throw new Error(`Unable to commit TUF output files: ${rollbackDetail}`, { cause: error });
    }
    let cleanupFailed = false;
    for (const entry of entries) {
      try {
        await rm(entry.backup, { force: true });
      } catch {
        cleanupFailed = true;
      }
    }
    if (!cleanupFailed) {
      await removeTufTransactionJournal(journalPath).catch(() => {
        cleanupFailed = true;
      });
    }
  } catch (error) {
    await cleanupCreatedDirs();
    throw error;
  }
}

function parseInstallPruneJournal(raw: unknown, journalPath: string): TufInstallPruneTransactionJournal {
  if (!isRecord(raw)) {
    throw new Error(
      `Invalid TUF installed target prune transaction journal ${journalPath}: expected an object.`,
    );
  }
  if (
    raw['version'] !== JOURNAL_VERSION ||
    raw['kind'] !== 'install_prune' ||
    typeof raw['transaction_id'] !== 'string' ||
    raw['transaction_id'].length === 0 ||
    (raw['status'] !== 'prepared' && raw['status'] !== 'committed') ||
    !isRecord(raw['state']) ||
    !Array.isArray(raw['moves'])
  ) {
    throw new Error(
      `Invalid TUF installed target prune transaction journal ${journalPath}: unsupported shape.`,
    );
  }
  const state = raw['state'];
  if (
    typeof state['target'] !== 'string' ||
    state['target'].length === 0 ||
    typeof state['temp'] !== 'string' ||
    state['temp'].length === 0 ||
    typeof state['backup'] !== 'string' ||
    state['backup'].length === 0
  ) {
    throw new Error(
      `Invalid TUF installed target prune transaction journal ${journalPath}: malformed state paths.`,
    );
  }
  const seenPaths = new Set<string>();
  const moves: TufInstallPruneTransactionMove[] = [];
  for (const item of raw['moves']) {
    if (
      !isRecord(item) ||
      typeof item['target_path'] !== 'string' ||
      item['target_path'].length === 0 ||
      typeof item['file_path'] !== 'string' ||
      item['file_path'].length === 0 ||
      typeof item['backup_path'] !== 'string' ||
      item['backup_path'].length === 0
    ) {
      throw new Error(
        `Invalid TUF installed target prune transaction journal ${journalPath}: malformed move entry.`,
      );
    }
    const filePath = resolve(item['file_path']);
    const backupPath = resolve(item['backup_path']);
    if (
      seenPaths.has(filePath) ||
      seenPaths.has(backupPath) ||
      filePath === backupPath
    ) {
      throw new Error(
        `Invalid TUF installed target prune transaction journal ${journalPath}: duplicate or colliding paths.`,
      );
    }
    seenPaths.add(filePath);
    seenPaths.add(backupPath);
    moves.push({
      target_path: item['target_path'],
      file_path: filePath,
      backup_path: backupPath,
    });
  }
  return {
    version: 1,
    kind: 'install_prune',
    transaction_id: raw['transaction_id'],
    status: raw['status'],
    state: {
      target: resolve(state['target']),
      temp: resolve(state['temp']),
      backup: resolve(state['backup']),
    },
    moves,
  };
}

export async function beginTufInstallPruneTransaction(input: {
  installStatePath: string;
  stateTempPath: string;
  stateBackupPath: string;
  moves: Array<{ targetPath: string; filePath: string; backupPath: string }>;
}): Promise<{
  journalPath: string;
  journal: TufInstallPruneTransactionJournal;
}> {
  const journalPath = tufPruneTransactionJournalPath(input.installStatePath);
  const journal: TufInstallPruneTransactionJournal = {
    version: 1,
    kind: 'install_prune',
    transaction_id: randomUUID(),
    status: 'prepared',
    state: {
      target: resolve(input.installStatePath),
      temp: resolve(input.stateTempPath),
      backup: resolve(input.stateBackupPath),
    },
    moves: input.moves.map((move) => ({
      target_path: move.targetPath,
      file_path: resolve(move.filePath),
      backup_path: resolve(move.backupPath),
    })),
  };
  await writeJsonDurable(journalPath, journal);
  return { journalPath, journal };
}

export async function commitTufInstallPruneTransaction(
  journalPath: string,
  journal: TufInstallPruneTransactionJournal,
): Promise<void> {
  await writeJsonDurable(journalPath, {
    ...journal,
    status: 'committed',
  } satisfies TufInstallPruneTransactionJournal);
}

export async function recoverTufInstallPruneTransaction(
  journalPath: string,
  options?: {
    expectedInstallStatePath?: string;
    expectedOutputDir?: string;
  },
): Promise<TufTransactionRecoveryResult> {
  const raw = await readJournalFile(journalPath);
  if (raw === null) return { status: 'none' };
  const journal = parseInstallPruneJournal(raw, journalPath);
  if (
    options?.expectedInstallStatePath !== undefined &&
    journal.state.target !== resolve(options.expectedInstallStatePath)
  ) {
    throw new Error(
      `TUF installed target prune journal ${journalPath} targets a different install state file.`,
    );
  }
  if (options?.expectedOutputDir !== undefined) {
    const outputRoot = resolve(options.expectedOutputDir);
    const prefix = outputRoot.endsWith(sep) ? outputRoot : `${outputRoot}${sep}`;
    if (journal.moves.some((move) => !move.file_path.startsWith(prefix))) {
      throw new Error(
        `TUF installed target prune journal ${journalPath} references files outside the output directory.`,
      );
    }
  }
  const errors: string[] = [];
  if (journal.status === 'prepared') {
    try {
      if (await pathExists(journal.state.backup)) {
        if (await pathExists(journal.state.target)) {
          await rm(journal.state.target, { force: true });
        }
        await rename(journal.state.backup, journal.state.target);
      } else if (!(await pathExists(journal.state.target))) {
        throw new Error(
          `original install state and backup are both missing for ${journal.state.target}`,
        );
      }
      if (await pathExists(journal.state.temp)) {
        await rm(journal.state.temp, { force: true });
      }
    } catch (error) {
      errors.push(error instanceof Error ? error.message : String(error));
    }
    for (const move of journal.moves) {
      try {
        if (await pathExists(move.backup_path)) {
          if (await pathExists(move.file_path)) {
            await rm(move.file_path, { force: true });
          }
          await rename(move.backup_path, move.file_path);
        } else if (!(await pathExists(move.file_path))) {
          throw new Error(
            `original installed target and backup are both missing for ${move.target_path}`,
          );
        }
      } catch (error) {
        errors.push(error instanceof Error ? error.message : String(error));
      }
    }
    if (errors.length > 0) {
      throw new Error(
        `Unable to roll back TUF installed target prune transaction ${journalPath}: ${errors.join('; ')}`,
      );
    }
    await removeTufTransactionJournal(journalPath);
    return { status: 'rolled_back' };
  }
  try {
    if (!(await pathExists(journal.state.target))) {
      throw new Error(`committed install state is missing: ${journal.state.target}`);
    }
    if (await pathExists(journal.state.temp)) {
      await rm(journal.state.temp, { force: true });
    }
    if (await pathExists(journal.state.backup)) {
      await rm(journal.state.backup, { force: true });
    }
  } catch (error) {
    errors.push(error instanceof Error ? error.message : String(error));
  }
  for (const move of journal.moves) {
    try {
      if (await pathExists(move.backup_path)) {
        await rm(move.backup_path, { force: true });
      }
    } catch (error) {
      errors.push(error instanceof Error ? error.message : String(error));
    }
  }
  if (errors.length > 0) {
    throw new Error(
      `Unable to finish committed TUF installed target prune transaction ${journalPath}: ${errors.join('; ')}`,
    );
  }
  await removeTufTransactionJournal(journalPath);
  return { status: 'rolled_forward' };
}
