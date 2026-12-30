'use strict';

const express = require('express');
const DonationRecord = require('../models/DonationRecord');
const Donor = require('../models/Donor');
const User = require('../models/User');
const { auth, requireRole } = require('../middleware/auth');

const router = express.Router();

function validateDonation(body) {
  const date = new Date(body.donationDate);
  if (!body.donationDate || !Number.isFinite(date.getTime())) return 'A valid donation date is required';
  if (date.getTime() > Date.now()) return 'Donation date cannot be in the future';
  if (!Number.isInteger(Number(body.units ?? 1)) || Number(body.units ?? 1) < 1 || Number(body.units ?? 1) > 10) {
    return 'Units must be a whole number between 1 and 10';
  }
  if (typeof body.location !== 'string' || !body.location.trim() || body.location.trim().length > 200) {
    return 'Donation location is required and must be 200 characters or fewer';
  }
  if (body.notes !== undefined && typeof body.notes !== 'string') return 'Donation notes must be text';
  if (String(body.notes || '').length > 2000) return 'Donation notes must be 2000 characters or fewer';
  return null;
}

function snapshotDonor(donor) {
  return {
    lastDonationDate: donor.lastDonationDate,
    availabilityStatus: donor.availabilityStatus,
    availability: donor.availability
  };
}

async function restoreDonorAndUser(donorId, userId, donorSnapshot, donationCount) {
  try {
    const donor = await Donor.findById(donorId);
    if (donor) {
      donor.lastDonationDate = donorSnapshot.lastDonationDate;
      donor.availabilityStatus = donorSnapshot.availabilityStatus;
      donor.availability = donorSnapshot.availability;
      await donor.save();
    }
    const user = await User.findById(userId);
    if (user) {
      user.donationCount = donationCount;
      await user.save();
    }
  } catch (rollbackError) {
    console.error('[DONATION] Compensation failed:', rollbackError.message);
  }
}

async function synchronizeDonationSummary(donorId) {
  const donor = await Donor.findById(donorId);
  if (!donor) throw new Error('Donor profile no longer exists');
  const user = await User.findById(donor.userId);
  if (!user) throw new Error('The donor account linked to this profile no longer exists');

  const records = await DonationRecord.find({ donorId: donor._id });
  const latestDate = records
    .map(record => new Date(record.donationDate))
    .filter(date => Number.isFinite(date.getTime()))
    .sort((a, b) => b.getTime() - a.getTime())[0];

  donor.lastDonationDate = latestDate || undefined;
  donor.availabilityStatus = 'Donated Recently';
  donor.availability = false;
  user.donationCount = records.length;

  await donor.save();
  await user.save();
  return { donor, user };
}

router.post('/', auth, requireRole('donor', 'admin'), async (req, res) => {
  try {
    const body = req.body || {};
    const validationError = validateDonation(body);
    if (validationError) return res.status(400).json({ message: validationError });

    let donor;
    if (req.user.role === 'admin' && body.donorId) {
      donor = await Donor.findById(body.donorId);
    } else {
      donor = await Donor.findOne({ userId: req.user._id });
    }
    if (!donor) return res.status(404).json({ message: 'Donor profile not found' });

    const donorUser = await User.findById(donor.userId);
    if (!donorUser) return res.status(409).json({ message: 'The donor account linked to this profile no longer exists' });

    const previousDonor = snapshotDonor(donor);
    const previousDonationCount = donorUser.donationCount || 0;
    let record;

    try {
      record = await DonationRecord.create({
        donorId: donor._id,
        donationDate: new Date(body.donationDate),
        units: Number(body.units ?? 1),
        location: body.location.trim(),
        notes: body.notes || ''
      });
      await synchronizeDonationSummary(donor._id);
    } catch (writeError) {
      if (record?._id) {
        try { await DonationRecord.deleteOne({ _id: record._id }); }
        catch (deleteError) { console.error('[DONATION] Could not remove incomplete record:', deleteError.message); }
      }
      await restoreDonorAndUser(donor._id, donorUser._id, previousDonor, previousDonationCount);
      throw writeError;
    }

    return res.status(201).json({
      message: 'Donation record created. Donor availability was updated to Donated Recently.',
      record
    });
  } catch (error) {
    console.error('[DONATION] Record creation failed:', error.message);
    return res.status(400).json({ message: 'Could not create donation record' });
  }
});

router.get('/my', auth, async (req, res) => {
  try {
    const donor = await Donor.findOne({ userId: req.user._id });
    if (!donor) return res.json([]);
    const records = await DonationRecord.find({ donorId: donor._id }).sort('-createdAt');
    return res.json(records);
  } catch {
    return res.status(500).json({ message: 'Could not load donation history' });
  }
});

router.get('/', auth, requireRole('admin'), async (_req, res) => {
  try {
    const records = await DonationRecord.find()
      .populate('donorId')
      .populate('recipientId')
      .sort('-createdAt');
    return res.json(records);
  } catch {
    return res.status(500).json({ message: 'Could not load donation records' });
  }
});

router.patch('/:id', auth, requireRole('admin'), async (req, res) => {
  try {
    const record = await DonationRecord.findById(req.params.id);
    if (!record) return res.status(404).json({ message: 'Donation record not found' });

    const body = req.body || {};
    const allowed = ['donationDate', 'units', 'location', 'notes'];
    if (Object.keys(body).some(key => !allowed.includes(key))) {
      return res.status(400).json({ message: 'Unsupported donation record field' });
    }
    const previous = {
      donationDate: record.donationDate,
      units: record.units,
      location: record.location,
      notes: record.notes
    };
    const next = {
      donationDate: body.donationDate ?? record.donationDate,
      units: body.units ?? record.units,
      location: body.location ?? record.location,
      notes: body.notes ?? record.notes
    };
    const validationError = validateDonation(next);
    if (validationError) return res.status(400).json({ message: validationError });

    record.donationDate = new Date(next.donationDate);
    record.units = Number(next.units);
    record.location = next.location.trim();
    record.notes = next.notes || '';
    await record.save();

    try {
      await synchronizeDonationSummary(record.donorId);
    } catch (syncError) {
      record.donationDate = previous.donationDate;
      record.units = previous.units;
      record.location = previous.location;
      record.notes = previous.notes;
      await record.save();
      throw syncError;
    }

    return res.json({ message: 'Donation record updated', record });
  } catch (error) {
    console.error('[DONATION] Record update failed:', error.message);
    return res.status(400).json({ message: 'Donation record update failed' });
  }
});

module.exports = router;
