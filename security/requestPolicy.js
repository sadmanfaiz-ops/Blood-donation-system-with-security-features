'use strict';

const ALLOWED_STATUSES = Object.freeze(['Pending', 'Approved', 'Fulfilled', 'Cancelled']);
const ADMIN_TRANSITIONS = Object.freeze({
  Pending: Object.freeze(['Approved', 'Cancelled']),
  Approved: Object.freeze(['Fulfilled', 'Cancelled']),
  Fulfilled: Object.freeze([]),
  Cancelled: Object.freeze([])
});

function canChangeRequestStatus({ actor, request, nextStatus }) {
  if (!actor || !request) return { allowed: false, statusCode: 404, message: 'Request not found' };
  if (!ALLOWED_STATUSES.includes(nextStatus)) {
    return { allowed: false, statusCode: 400, message: 'Invalid request status' };
  }

  const isAdmin = actor.role === 'admin';
  const isOwner = String(request.recipientId) === String(actor._id);
  if (!isAdmin && !isOwner) {
    return { allowed: false, statusCode: 403, message: 'Forbidden' };
  }

  const currentStatus = String(request.status || 'Pending');
  if (isAdmin) {
    const allowedNext = ADMIN_TRANSITIONS[currentStatus] || [];
    if (!allowedNext.includes(nextStatus)) {
      return {
        allowed: false,
        statusCode: 409,
        message: `Invalid administrator status transition: ${currentStatus} to ${nextStatus}`
      };
    }
    return { allowed: true };
  }

  const isRecipient = actor.role === 'recipient' || actor.isRecipient === true;
  if (!isRecipient) {
    return { allowed: false, statusCode: 403, message: 'Only recipients may cancel their own requests' };
  }
  if (currentStatus !== 'Pending') {
    return { allowed: false, statusCode: 409, message: 'Only pending requests can be cancelled by the recipient' };
  }
  if (nextStatus !== 'Cancelled') {
    return { allowed: false, statusCode: 403, message: 'Recipients may only cancel their own pending requests' };
  }
  return { allowed: true };
}

function canEditRequest({ actor, request }) {
  if (!actor || !request) return { allowed: false, statusCode: 404, message: 'Request not found' };
  const isAdmin = actor.role === 'admin';
  const isOwner = String(request.recipientId) === String(actor._id);
  if (!isAdmin && !isOwner) return { allowed: false, statusCode: 403, message: 'Forbidden' };
  if (String(request.status || 'Pending') !== 'Pending') {
    return { allowed: false, statusCode: 409, message: 'Only pending requests can be edited' };
  }
  if (!isAdmin && !(actor.role === 'recipient' || actor.isRecipient === true)) {
    return { allowed: false, statusCode: 403, message: 'Only recipients may edit their own requests' };
  }
  return { allowed: true };
}

module.exports = { ALLOWED_STATUSES, ADMIN_TRANSITIONS, canChangeRequestStatus, canEditRequest };
