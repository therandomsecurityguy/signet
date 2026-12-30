import { lstat, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import {
  recoverTufFileTransaction,
  recoverTufInstallPruneTransaction,
  tufFileTransactionJournalPath,
  tufPruneTransactionJournalPath,
  writeTufFilesAtomically,
} from '../src/tuf-transaction.js';

const tempDirs: string[] = [];

afterEach(async () => {
  for (const dir of tempDirs.splice(0)) {
    await rm(dir, { recursive: true, force: true });
  }
});

async function makeTempDir(label: string): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), `signet-tuf-transaction-${label}-`));
  tempDirs.push(dir);
  return dir;
}

async function exists(filePath: string): Promise<boolean> {
  try {
    await lstat(filePath);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return false;
    throw error;
  }
}

describe('TUF local file transaction recovery', () => {

  it('creates nested parent directories, journals them, and removes them on failure', async () => {
    const dir = await makeTempDir('nested-write');
    const nestedTarget = path.join(dir, 'installed', 'nested', 'dir', 'file.json');
    await writeTufFilesAtomically([
      {
        path: nestedTarget,
        bytes: Buffer.from('nested-bytes', 'utf8'),
        create_parent_dirs: true,
        parent_root: path.join(dir, 'installed'),
      },
    ]);
    expect(await readFile(nestedTarget, 'utf8')).toBe('nested-bytes');
    const installedRoot = path.join(dir, 'installed');
    const journalFiles = (await readdir(installedRoot)).filter((name) => name.startsWith('.signet-tuf-txn-'));
    expect(journalFiles).toEqual([]);

    const blockedRoot = path.join(dir, 'blocked-root');
    await mkdir(blockedRoot, { recursive: true });
    await writeFile(path.join(blockedRoot, 'blocked'), 'not-a-directory', 'utf8');
    await expect(
      writeTufFilesAtomically([
        {
          path: path.join(blockedRoot, 'newdir', 'first.json'),
          bytes: Buffer.from('first', 'utf8'),
          create_parent_dirs: true,
          parent_root: blockedRoot,
        },
        {
          path: path.join(blockedRoot, 'blocked', 'second.json'),
          bytes: Buffer.from('second', 'utf8'),
          create_parent_dirs: true,
          parent_root: blockedRoot,
        },
      ]),
    ).rejects.toThrow(/non-directory or symbolic-link parent/);
    expect(await exists(path.join(blockedRoot, 'newdir'))).toBe(false);

    const recoveryRoot = path.join(dir, 'recovery');
    const createdDirs = [
      path.join(recoveryRoot, 'nested'),
      path.join(recoveryRoot, 'nested', 'deep'),
    ];
    await mkdir(createdDirs[1]!, { recursive: true });
    const target = path.join(createdDirs[1]!, 'file.json');
    const temp = `${target}.tmp`;
    await writeFile(temp, 'partial', 'utf8');
    const journalPath = path.join(dir, 'nested-rollback-journal.json');
    await writeFile(
      journalPath,
      JSON.stringify({
        version: 1,
        kind: 'file_replace',
        transaction_id: 'txn-nested-rollback',
        status: 'prepared',
        entries: [{ target, temp, backup: `${target}.bak`, had_existing: false }],
        created_dirs: createdDirs,
      }),
      'utf8',
    );
    await expect(recoverTufFileTransaction(journalPath)).resolves.toEqual({ status: 'rolled_back' });
    expect(await exists(target)).toBe(false);
    expect(await exists(createdDirs[0]!)).toBe(false);
    expect(await exists(journalPath)).toBe(false);
  });

  it('rejects tampered created_dirs outside the transaction target tree without removing directories', async () => {
    const dir = await makeTempDir('nested-tamper');
    const outputRoot = path.join(dir, 'output');
    const target = path.join(outputRoot, 'nested', 'file.json');
    await mkdir(path.dirname(target), { recursive: true });
    const temp = `${target}.tmp`;
    await writeFile(temp, 'partial', 'utf8');
    const outside = path.join(dir, 'outside-empty');
    await mkdir(outside);
    const journalPath = path.join(dir, 'tampered-journal.json');
    await writeFile(
      journalPath,
      JSON.stringify({
        version: 1,
        kind: 'file_replace',
        transaction_id: 'txn-tampered-dirs',
        status: 'prepared',
        entries: [{ target, temp, backup: `${target}.bak`, had_existing: false }],
        created_dirs: [outside],
      }),
      'utf8',
    );
    await expect(recoverTufFileTransaction(journalPath)).rejects.toThrow(/created_dirs/);
    expect(await exists(outside)).toBe(true);
    expect(await exists(journalPath)).toBe(true);
    expect(await exists(temp)).toBe(true);

    await writeFile(
      journalPath,
      JSON.stringify({
        version: 1,
        kind: 'file_replace',
        transaction_id: 'txn-tampered-dirs-target',
        status: 'prepared',
        entries: [{ target, temp, backup: `${target}.bak`, had_existing: false }],
        created_dirs: [target],
      }),
      'utf8',
    );
    await expect(recoverTufFileTransaction(journalPath)).rejects.toThrow(/created_dirs/);
    expect(await exists(target)).toBe(false);
  });

  it('rolls back a partially committed file replacement using the prepared journal', async () => {
    const dir = await makeTempDir('file-rollback');
    const first = path.join(dir, 'first.json');
    const second = path.join(dir, 'second.json');
    const third = path.join(dir, 'third.json');
    const journalPath = tufFileTransactionJournalPath([first, second, third]);
    const tempFirst = `${first}.tmp`;
    const backupFirst = `${first}.bak`;
    const tempSecond = `${second}.tmp`;
    const backupSecond = `${second}.bak`;
    const tempThird = `${third}.tmp`;
    const backupThird = `${third}.bak`;

    await writeFile(first, 'new-first', 'utf8');
    await writeFile(backupFirst, 'old-first', 'utf8');
    await writeFile(second, 'old-second', 'utf8');
    await writeFile(tempSecond, 'new-second', 'utf8');
    await writeFile(third, 'new-third', 'utf8');
    await writeFile(
      journalPath,
      JSON.stringify({
        version: 1,
        kind: 'file_replace',
        transaction_id: 'txn-rollback',
        status: 'prepared',
        entries: [
          { target: first, temp: tempFirst, backup: backupFirst, had_existing: true },
          { target: second, temp: tempSecond, backup: backupSecond, had_existing: true },
          { target: third, temp: tempThird, backup: backupThird, had_existing: false },
        ],
      }),
      'utf8',
    );

    await expect(
      recoverTufFileTransaction(journalPath, { expectedTargets: [first, second, third] }),
    ).resolves.toEqual({ status: 'rolled_back' });
    expect(await readFile(first, 'utf8')).toBe('old-first');
    expect(await readFile(second, 'utf8')).toBe('old-second');
    expect(await exists(third)).toBe(false);
    for (const pathValue of [
      journalPath,
      tempFirst,
      backupFirst,
      tempSecond,
      backupSecond,
      tempThird,
      backupThird,
    ]) {
      expect(await exists(pathValue)).toBe(false);
    }
  });

  it('finishes a committed file replacement by removing backups and the journal', async () => {
    const dir = await makeTempDir('file-commit');
    const target = path.join(dir, 'target.json');
    const backup = `${target}.bak`;
    const temp = `${target}.tmp`;
    const journalPath = tufFileTransactionJournalPath([target]);
    await writeFile(target, 'new-target', 'utf8');
    await writeFile(backup, 'old-target', 'utf8');
    await writeFile(temp, 'leftover-temp', 'utf8');
    await writeFile(
      journalPath,
      JSON.stringify({
        version: 1,
        kind: 'file_replace',
        transaction_id: 'txn-commit',
        status: 'committed',
        entries: [{ target, temp, backup, had_existing: true }],
      }),
      'utf8',
    );

    await expect(recoverTufFileTransaction(journalPath)).resolves.toEqual({
      status: 'rolled_forward',
    });
    expect(await readFile(target, 'utf8')).toBe('new-target');
    expect(await exists(backup)).toBe(false);
    expect(await exists(temp)).toBe(false);
    expect(await exists(journalPath)).toBe(false);
  });

  it('rejects a journal that does not match the requested target set', async () => {
    const dir = await makeTempDir('file-mismatch');
    const first = path.join(dir, 'first.json');
    const second = path.join(dir, 'second.json');
    const journalPath = tufFileTransactionJournalPath([first, second]);
    await writeFile(
      journalPath,
      JSON.stringify({
        version: 1,
        kind: 'file_replace',
        transaction_id: 'txn-mismatch',
        status: 'prepared',
        entries: [
          { target: first, temp: `${first}.tmp`, backup: `${first}.bak`, had_existing: false },
          { target: second, temp: `${second}.tmp`, backup: `${second}.bak`, had_existing: false },
        ],
      }),
      'utf8',
    );
    await expect(
      recoverTufFileTransaction(journalPath, { expectedTargets: [first] }),
    ).rejects.toThrow(/does not match the requested target paths/);
    expect(await exists(journalPath)).toBe(true);
  });

  it('writes multiple files atomically without leaving transaction artifacts', async () => {
    const dir = await makeTempDir('file-write');
    const first = path.join(dir, 'first.txt');
    const second = path.join(dir, 'second.txt');
    await writeFile(first, 'old-first', 'utf8');
    await writeTufFilesAtomically([
      { path: first, bytes: Buffer.from('new-first', 'utf8') },
      { path: second, bytes: Buffer.from('new-second', 'utf8') },
    ]);
    expect(await readFile(first, 'utf8')).toBe('new-first');
    expect(await readFile(second, 'utf8')).toBe('new-second');
    expect(await exists(tufFileTransactionJournalPath([first, second]))).toBe(false);
    expect(await exists(`${first}.bak`)).toBe(false);
    expect(await exists(`${second}.tmp`)).toBe(false);
  });
});

describe('TUF installed-target prune transaction recovery', () => {
  it('rolls back a prepared prune transaction before the next invocation', async () => {
    const dir = await makeTempDir('prune-rollback');
    const outputDir = path.join(dir, 'installed');
    await mkdir(outputDir, { recursive: true });
    const installStatePath = path.join(dir, 'install-state.json');
    const alpha = path.join(outputDir, 'alpha.json');
    const beta = path.join(outputDir, 'beta.json');
    const alphaBackup = path.join(outputDir, '.tuf-prune-alpha.bak');
    const betaBackup = path.join(outputDir, '.tuf-prune-beta.bak');
    const stateBackup = `${installStatePath}.bak`;
    const stateTemp = `${installStatePath}.tmp`;
    const journalPath = tufPruneTransactionJournalPath(installStatePath);

    await writeFile(installStatePath, 'new-state', 'utf8');
    await writeFile(stateBackup, 'old-state', 'utf8');
    await writeFile(stateTemp, 'temp-state', 'utf8');
    await writeFile(alphaBackup, 'alpha-bytes', 'utf8');
    await writeFile(beta, 'beta-bytes', 'utf8');
    await writeFile(
      journalPath,
      JSON.stringify({
        version: 1,
        kind: 'install_prune',
        transaction_id: 'prune-rollback',
        status: 'prepared',
        state: { target: installStatePath, temp: stateTemp, backup: stateBackup },
        moves: [
          { target_path: 'alpha.json', file_path: alpha, backup_path: alphaBackup },
          { target_path: 'beta.json', file_path: beta, backup_path: betaBackup },
        ],
      }),
      'utf8',
    );

    await expect(
      recoverTufInstallPruneTransaction(journalPath, {
        expectedInstallStatePath: installStatePath,
        expectedOutputDir: outputDir,
      }),
    ).resolves.toEqual({ status: 'rolled_back' });
    expect(await readFile(installStatePath, 'utf8')).toBe('old-state');
    expect(await readFile(alpha, 'utf8')).toBe('alpha-bytes');
    expect(await readFile(beta, 'utf8')).toBe('beta-bytes');
    for (const pathValue of [
      journalPath,
      stateBackup,
      stateTemp,
      alphaBackup,
      betaBackup,
    ]) {
      expect(await exists(pathValue)).toBe(false);
    }
  });

  it('finishes a committed prune transaction cleanup without reviving pruned files', async () => {
    const dir = await makeTempDir('prune-commit');
    const outputDir = path.join(dir, 'installed');
    await mkdir(outputDir, { recursive: true });
    const installStatePath = path.join(dir, 'install-state.json');
    const alpha = path.join(outputDir, 'alpha.json');
    const alphaBackup = path.join(outputDir, '.tuf-prune-alpha.bak');
    const stateBackup = `${installStatePath}.bak`;
    const stateTemp = `${installStatePath}.tmp`;
    const journalPath = tufPruneTransactionJournalPath(installStatePath);

    await writeFile(installStatePath, 'new-state', 'utf8');
    await writeFile(stateBackup, 'old-state', 'utf8');
    await writeFile(stateTemp, 'stale-temp', 'utf8');
    await writeFile(alphaBackup, 'alpha-bytes', 'utf8');
    await writeFile(
      journalPath,
      JSON.stringify({
        version: 1,
        kind: 'install_prune',
        transaction_id: 'prune-commit',
        status: 'committed',
        state: { target: installStatePath, temp: stateTemp, backup: stateBackup },
        moves: [
          { target_path: 'alpha.json', file_path: alpha, backup_path: alphaBackup },
        ],
      }),
      'utf8',
    );

    await expect(
      recoverTufInstallPruneTransaction(journalPath, {
        expectedInstallStatePath: installStatePath,
        expectedOutputDir: outputDir,
      }),
    ).resolves.toEqual({ status: 'rolled_forward' });
    expect(await readFile(installStatePath, 'utf8')).toBe('new-state');
    expect(await exists(alpha)).toBe(false);
    for (const pathValue of [journalPath, stateBackup, stateTemp, alphaBackup]) {
      expect(await exists(pathValue)).toBe(false);
    }
  });

  it('refuses prune move entries outside the expected output directory', async () => {
    const dir = await makeTempDir('prune-outside');
    const outputDir = path.join(dir, 'installed');
    await mkdir(outputDir, { recursive: true });
    const installStatePath = path.join(dir, 'install-state.json');
    const outside = path.join(dir, 'outside.txt');
    const backup = path.join(outputDir, '.tuf-prune-outside.bak');
    const journalPath = tufPruneTransactionJournalPath(installStatePath);
    await writeFile(installStatePath, 'state', 'utf8');
    await writeFile(outside, 'outside-bytes', 'utf8');
    await writeFile(
      journalPath,
      JSON.stringify({
        version: 1,
        kind: 'install_prune',
        transaction_id: 'prune-outside',
        status: 'prepared',
        state: {
          target: installStatePath,
          temp: `${installStatePath}.tmp`,
          backup: `${installStatePath}.bak`,
        },
        moves: [{ target_path: 'outside.txt', file_path: outside, backup_path: backup }],
      }),
      'utf8',
    );
    await expect(
      recoverTufInstallPruneTransaction(journalPath, {
        expectedInstallStatePath: installStatePath,
        expectedOutputDir: outputDir,
      }),
    ).rejects.toThrow(/references files outside the output directory/);
    expect(await readFile(outside, 'utf8')).toBe('outside-bytes');
    expect(await exists(journalPath)).toBe(true);
  });
});
