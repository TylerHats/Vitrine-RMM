import test from 'node:test';
import assert from 'node:assert/strict';
import { classifyFileTransferError } from '../src/utils/fileTransferErrors.js';

test('classifyFileTransferError maps agent file errors to friendly HTTP responses', () => {
  assert.equal(classifyFileTransferError('Path is a directory').status, 400);
  assert.equal(classifyFileTransferError(new Error('No such file or directory')).status, 404);
  assert.equal(classifyFileTransferError('NOT_FOUND').status, 404);
  assert.equal(classifyFileTransferError('Permission denied').status, 403);
  assert.equal(classifyFileTransferError('File exceeds 10MB download limit').status, 413);
  assert.equal(classifyFileTransferError('Remote file unreadable').status, 422);
  const offline = classifyFileTransferError("[Tunnel Unavailable] Neither a live session nor an agent is connected for 'x'");
  assert.equal(offline.status, 503);
  assert.match(offline.error, /offline or reconnecting/);
  assert.equal(classifyFileTransferError('something odd').status, 502);
});
