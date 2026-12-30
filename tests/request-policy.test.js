'use strict';

const assert = require('assert');
const { canChangeRequestStatus, canEditRequest } = require('../security/requestPolicy');

const owner = { _id: 'recipient-1', role: 'recipient', isRecipient: true };
const otherRecipient = { _id: 'recipient-2', role: 'recipient', isRecipient: true };
const donor = { _id: 'donor-1', role: 'donor', isDonor: true };
const admin = { _id: 'admin-1', role: 'admin' };

function request(status, recipientId = 'recipient-1') {
  return { _id: 'request-1', recipientId, status };
}

function allowed(actor, current, next) {
  return canChangeRequestStatus({ actor, request: request(current), nextStatus: next }).allowed;
}

assert(allowed(owner, 'Pending', 'Cancelled'), 'Owner must be able to cancel own pending request');
assert(!allowed(owner, 'Approved', 'Cancelled'), 'Owner must not cancel an approved request');
assert(!allowed(owner, 'Fulfilled', 'Cancelled'), 'Owner must not cancel a fulfilled request');
assert(!allowed(owner, 'Pending', 'Approved'), 'Owner must not approve own request');
assert(!allowed(owner, 'Pending', 'Fulfilled'), 'Owner must not fulfil own request');
assert(!canChangeRequestStatus({ actor: otherRecipient, request: request('Pending'), nextStatus: 'Cancelled' }).allowed,
  'Another recipient must not change the request');
assert(!canChangeRequestStatus({ actor: donor, request: request('Pending'), nextStatus: 'Cancelled' }).allowed,
  'Donor must not change recipient request status');

assert(allowed(admin, 'Pending', 'Approved'), 'Admin must approve pending request');
assert(allowed(admin, 'Pending', 'Cancelled'), 'Admin may cancel pending request');
assert(!allowed(admin, 'Pending', 'Fulfilled'), 'Admin must approve before fulfilment');
assert(allowed(admin, 'Approved', 'Fulfilled'), 'Admin may fulfil approved request');
assert(allowed(admin, 'Approved', 'Cancelled'), 'Admin may cancel approved request');
assert(!allowed(admin, 'Fulfilled', 'Cancelled'), 'Fulfilled request is terminal');
assert(!allowed(admin, 'Cancelled', 'Approved'), 'Cancelled request is terminal');
assert(!allowed(admin, 'Approved', 'Pending'), 'Status cannot move backwards');

assert(canEditRequest({ actor: owner, request: request('Pending') }).allowed);
assert(!canEditRequest({ actor: owner, request: request('Approved') }).allowed);
assert(!canEditRequest({ actor: otherRecipient, request: request('Pending') }).allowed);
assert(!canEditRequest({ actor: donor, request: request('Pending') }).allowed);
assert(canEditRequest({ actor: admin, request: request('Pending') }).allowed);
assert(!canEditRequest({ actor: admin, request: request('Fulfilled') }).allowed);

console.log('PASS request policy: owner isolation, pending-only recipient cancellation/edit, admin transitions and terminal statuses');
