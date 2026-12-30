'use strict';

const express = require('express');
const BloodRequest = require('../models/BloodRequest');
const User = require('../models/User');
const { auth, requireRole } = require('../middleware/auth');
const { sendNotificationsNearby, sendEmailNotification } = require('../utils/notifications');
const { findNearbyDonors } = require('../utils/mapService');
const { logEvent } = require('../utils/analyticsService');
const { canChangeRequestStatus, canEditRequest } = require('../security/requestPolicy');

const router = express.Router();
const EDITABLE_FIELDS = Object.freeze([
  'bloodGroup', 'quantityRequired', 'hospitalName', 'location',
  'urgencyLevel', 'neededBefore', 'description'
]);

function validateRequestPayload(body) {
  if (body.bloodGroup !== undefined &&
      !['O+', 'O-', 'A+', 'A-', 'B+', 'B-', 'AB+', 'AB-'].includes(body.bloodGroup)) {
    return 'Invalid blood group';
  }
  if (body.urgencyLevel !== undefined && !['Low', 'Medium', 'High'].includes(body.urgencyLevel)) {
    return 'Invalid urgency level';
  }
  if (body.quantityRequired !== undefined &&
      (!Number.isInteger(Number(body.quantityRequired)) ||
       Number(body.quantityRequired) < 1 || Number(body.quantityRequired) > 20)) {
    return 'Quantity must be a whole number between 1 and 20';
  }
  for (const field of ['hospitalName', 'location']) {
    if (body[field] !== undefined &&
        (typeof body[field] !== 'string' || !body[field].trim() || body[field].trim().length > 200)) {
      return `Invalid ${field}`;
    }
  }
  if (body.description !== undefined &&
      (typeof body.description !== 'string' || body.description.length > 2000)) {
    return 'Description must be 2000 characters or fewer';
  }
  if (body.neededBefore !== undefined && body.neededBefore !== null && body.neededBefore !== '' &&
      !Number.isFinite(new Date(body.neededBefore).getTime())) {
    return 'Invalid required-by date';
  }
  return null;
}

async function changeRequestStatus(req, res) {
  try {
    const body = req.body || {};
    const request = await BloodRequest.findById(req.params.id);
    if (!request) return res.status(404).json({ message: 'Request not found' });

    const decision = canChangeRequestStatus({
      actor: req.user,
      request,
      nextStatus: body.status
    });
    if (!decision.allowed) {
      return res.status(decision.statusCode).json({ message: decision.message });
    }

    request.status = body.status;
    await request.save();

    if (request.status === 'Fulfilled') {
      await logEvent('REQUEST_FULFILLED', {
        userId: req.user._id,
        requestId: request._id,
        metadata: { status: request.status }
      });
    }

    try {
      const recipient = await User.findById(request.recipientId);
      if (recipient?.email) {
        await sendEmailNotification(
          recipient.email,
          `Blood request ${request.status}`,
          `Your blood request status is now ${request.status}.`
        );
      }
    } catch (notificationError) {
      console.warn('[REQUEST] Status changed but notification failed:', notificationError.message);
    }

    return res.json({ message: 'Request status updated', request });
  } catch (error) {
    if (error.name === 'VersionError') {
      return res.status(409).json({ message: 'Request status changed concurrently. Refresh and try again.' });
    }
    console.error('[REQUEST] Status update failed:', error.message);
    return res.status(400).json({ message: 'Status update failed' });
  }
}

async function editRequestDetails(req, res) {
  try {
    const body = req.body || {};
    const request = await BloodRequest.findById(req.params.id);
    if (!request) return res.status(404).json({ message: 'Request not found' });

    const decision = canEditRequest({ actor: req.user, request });
    if (!decision.allowed) {
      return res.status(decision.statusCode).json({ message: decision.message });
    }

    if (Object.prototype.hasOwnProperty.call(body, 'status')) {
      return res.status(400).json({ message: 'Use the request status endpoint to change status' });
    }

    const validationError = validateRequestPayload(body);
    if (validationError) return res.status(400).json({ message: validationError });

    const fieldsToUpdate = EDITABLE_FIELDS.filter(field =>
      Object.prototype.hasOwnProperty.call(body, field)
    );
    if (!fieldsToUpdate.length) {
      return res.status(400).json({ message: 'No editable request fields were supplied' });
    }

    for (const field of fieldsToUpdate) {
      if (field === 'quantityRequired') request[field] = Number(body[field]);
      else if (field === 'neededBefore' && (body[field] === '' || body[field] === null)) request[field] = undefined;
      else request[field] = body[field];
    }

    await request.save();
    return res.json({ message: 'Request updated', request });
  } catch (error) {
    if (error.name === 'VersionError') {
      return res.status(409).json({ message: 'Request changed concurrently. Refresh and try again.' });
    }
    console.error('[REQUEST] Edit failed:', error.message);
    return res.status(400).json({ message: 'Request update failed' });
  }
}

// Create emergency blood request.
router.post('/', auth, requireRole('recipient', 'admin'), async (req, res) => {
  try {
    const { bloodGroup, quantityRequired, hospitalName, location, urgencyLevel, neededBefore, description } = req.body || {};
    if (!bloodGroup || quantityRequired === undefined || !hospitalName || !location || !urgencyLevel) {
      return res.status(400).json({ message: 'Blood group, quantity, hospital, location and urgency are required' });
    }
    const validationError = validateRequestPayload({
      bloodGroup, quantityRequired, hospitalName, location, urgencyLevel,
      neededBefore, description: description || ''
    });
    if (validationError) return res.status(400).json({ message: validationError });

    const request = await BloodRequest.create({
      recipientId: req.user._id,
      bloodGroup,
      quantityRequired: Number(quantityRequired),
      hospitalName: hospitalName.trim(),
      location: location.trim(),
      urgencyLevel,
      neededBefore: neededBefore || undefined,
      description: description || ''
    });

    await logEvent('REQUEST_CREATED', {
      userId: req.user._id,
      requestId: request._id,
      metadata: { bloodGroup, location, urgencyLevel }
    });

    try {
      const nearby = await findNearbyDonors(bloodGroup, location);
      if (nearby.length) await sendNotificationsNearby(nearby, request);
    } catch (notificationError) {
      console.warn('[REQUEST] Request created but donor notification failed:', notificationError.message);
    }

    return res.status(201).json(request);
  } catch (error) {
    console.error('[REQUEST] Creation failed:', error.message);
    return res.status(400).json({ message: 'Could not create blood request' });
  }
});

// Recipient's own requests.
router.get('/my', auth, async (req, res) => {
  try {
    const items = await BloodRequest.find({ recipientId: req.user._id }).sort('-createdAt');
    return res.json(items);
  } catch {
    return res.status(500).json({ message: 'Could not load your requests' });
  }
});

router.get('/nearby', auth, requireRole('recipient', 'admin'), async (req, res) => {
  try {
    const donors = await findNearbyDonors(req.query.bloodGroup, req.query.location);
    return res.json(donors);
  } catch {
    return res.status(500).json({ message: 'Nearby donor search failed' });
  }
});

// Administrator-only request list.
router.get('/', auth, requireRole('admin'), async (_req, res) => {
  try {
    const items = await BloodRequest.find().populate('recipientId').sort('-createdAt');
    return res.json(items);
  } catch {
    return res.status(500).json({ message: 'Could not load blood requests' });
  }
});

// Both legacy and current status routes use exactly the same transition policy.
router.patch('/:id/status', auth, changeRequestStatus);
router.put('/:id/status', auth, changeRequestStatus);

// Compatibility route used by the existing recipient page for cancellation.
// A status-only PATCH is routed through the same authorization/transition policy.
router.patch('/:id', auth, async (req, res) => {
  const body = req.body || {};
  if (Object.prototype.hasOwnProperty.call(body, 'status')) {
    if (Object.keys(body).some(key => key !== 'status')) {
      return res.status(400).json({ message: 'Do not combine status changes with request edits' });
    }
    return changeRequestStatus(req, res);
  }
  return editRequestDetails(req, res);
});

router.put('/:id', auth, editRequestDetails);

module.exports = router;
