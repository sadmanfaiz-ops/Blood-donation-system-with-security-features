const express = require('express');
const User = require('../models/User');
const Donor = require('../models/Donor');
const BloodRequest = require('../models/BloodRequest');
const { auth, requireRole } = require('../middleware/auth');
const { makeBlindIndex } = require('../security/cryptoService');

const router = express.Router();

router.get('/user', auth, async (req, res) => {
  try {
    const userId = req.user._id;
    const donationCount = req.user.donationCount || 0;
    const [totalRequests, activeRequests, donors] = await Promise.all([
      BloodRequest.countDocuments({ recipientId: userId }),
      BloodRequest.countDocuments({
        recipientId: userId,
        statusLookup: { $in: ['Pending', 'Approved'].map(status => makeBlindIndex('status', status)) }
      }),
      Donor.find({
        statusLookup: makeBlindIndex('status', 'Approved'),
        bloodGroupLookup: makeBlindIndex('bloodGroup', req.user.bloodGroup)
      })
    ]);
    const bloodGroupAvailability = donors.filter(donor =>
      donor.availability === true &&
      String(donor.bloodGroup) === String(req.user.bloodGroup) &&
      String(donor.location || '').toLowerCase().includes(String(req.user.location || '').toLowerCase())
    ).length;
    return res.json({ donationCount, totalRequests, activeRequests, bloodGroupAvailability });
  } catch (error) {
    console.error('[DASHBOARD] User dashboard error:', error.message);
    return res.status(500).json({ message: 'Dashboard data unavailable' });
  }
});

router.get('/admin', auth, requireRole('admin'), async (_req, res) => {
  try {
    const approvedStatus = makeBlindIndex('status', 'Approved');
    const pendingStatus = makeBlindIndex('status', 'Pending');
    const fulfilledStatus = makeBlindIndex('status', 'Fulfilled');
    const [donors, approvedDonors, pendingDonors, totalRequests, fulfilledRequests, monthlyTrend] = await Promise.all([
      Donor.countDocuments(),
      Donor.countDocuments({ statusLookup: approvedStatus }),
      Donor.countDocuments({ statusLookup: pendingStatus }),
      BloodRequest.countDocuments(),
      BloodRequest.countDocuments({ statusLookup: fulfilledStatus }),
      BloodRequest.aggregate([
        { $group: { _id: { $substr: ['$createdAt', 0, 7] }, total: { $sum: 1 } } },
        { $sort: { _id: 1 } }
      ])
    ]);
    return res.json({ donors, approvedDonors, pendingDonors, totalRequests, fulfilledRequests, monthlyTrend });
  } catch (error) {
    console.error('[DASHBOARD] Admin dashboard error:', error.message);
    return res.status(500).json({ message: 'Admin dashboard unavailable' });
  }
});

module.exports = router;
