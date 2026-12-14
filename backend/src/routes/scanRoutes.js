const express = require('express');
const router = express.Router();
const { analyzeScan, getScanHistory, getScanById } = require('../controllers/scanController');
const authMiddleware = require('../Middleware/authMiddleware');

// POST /api/scans/analyze  - scan code (costs 1 credit)
// GET  /api/scans/history  - list the user's scans
// GET  /api/scans/:id      - one scan with its findings
router.use(authMiddleware);

router.post('/analyze', analyzeScan);
router.get('/history', getScanHistory);
router.get('/:id', getScanById);

module.exports = router;
