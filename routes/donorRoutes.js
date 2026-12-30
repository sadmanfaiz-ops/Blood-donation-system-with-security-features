const express=require('express');
const Donor=require('../models/Donor');
const User=require('../models/User');
const {auth,requireRole}=require('../middleware/auth');
const {getCoordinatesByRegion,isValidRegion}=require('../utils/regionCoordinates');
const {logEvent}=require('../utils/analyticsService');
const {makeBlindIndex}=require('../security/cryptoService');
const router=express.Router();
function normalizeGroup(value){let g=String(value||'').trim().toUpperCase();if(['A','B','AB','O'].includes(g))g+='+';return g;}
function distanceKm(a,b){
 const rad=x=>x*Math.PI/180,R=6371,dLat=rad(b.lat-a.lat),dLon=rad(b.lng-a.lng);
 const h=Math.sin(dLat/2)**2+Math.cos(rad(a.lat))*Math.cos(rad(b.lat))*Math.sin(dLon/2)**2;
 return 2*R*Math.asin(Math.sqrt(h));
}
function coordsOf(d){const c=d.coordinates;if(c&&Array.isArray(c.coordinates)&&c.coordinates.length===2)return{lng:Number(c.coordinates[0]),lat:Number(c.coordinates[1])};if(d.latitude!=null&&d.longitude!=null)return{lat:Number(d.latitude),lng:Number(d.longitude)};return null;}
router.get('/regions/list',(req,res)=>{
 try{const {getAvailableRegions}=require('../utils/regionCoordinates');res.json({success:true,count:getAvailableRegions().length,regions:getAvailableRegions()});}
 catch(err){res.status(500).json({message:'Could not load regions'});}
});
router.get('/nearest',auth,requireRole('recipient','admin'),async(req,res)=>{
 try{
  let lat,lng;const {region,radius=5,bloodGroup}=req.query;
  if(region){if(!isValidRegion(region))return res.status(400).json({message:'Unsupported region'});const c=getCoordinatesByRegion(region);lat=c.latitude;lng=c.longitude;}
  else{lat=Number(req.query.lat);lng=Number(req.query.lng);}
  if(!Number.isFinite(lat)||!Number.isFinite(lng))return res.status(400).json({message:'Provide valid latitude/longitude or a supported region'});
  const maxKm=Math.min(Math.max(Number(radius)||5,1),100);
  const normalizedGroup=bloodGroup?normalizeGroup(bloodGroup):null;
  if(normalizedGroup&&!['O+','O-','A+','A-','B+','B-','AB+','AB-'].includes(normalizedGroup))return res.status(400).json({message:'Invalid blood group'});
  const donorQuery={statusLookup:makeBlindIndex('status','Approved')};if(normalizedGroup)donorQuery.bloodGroupLookup=makeBlindIndex('bloodGroup',normalizedGroup);
  const donors=await Donor.find(donorQuery);
  const results=donors.filter(d=>d.availability===true&&(!normalizedGroup||normalizeGroup(d.bloodGroup)===normalizedGroup)).map(d=>{
   const c=coordsOf(d);if(!c)return null;const km=distanceKm({lat,lng},c);return km<=maxKm?{...d.toJSON(),distanceKm:Number(km.toFixed(2)),distanceText:`${km.toFixed(2)} km away`}:null;
  }).filter(Boolean).sort((a,b)=>a.distanceKm-b.distanceKm).slice(0,50);
  res.json({success:true,count:results.length,donors:results});
 }catch(err){res.status(500).json({message:'Nearest donor search failed',details:err.message});}
});
router.get('/search',auth,requireRole('recipient','admin'),async(req,res)=>{
 try{
  const group=req.query.bloodGroup?normalizeGroup(req.query.bloodGroup):null;
  if(group&&!['O+','O-','A+','A-','B+','B-','AB+','AB-'].includes(group))return res.status(400).json({message:'Invalid blood group'});
  const location=String(req.query.location||'').trim().toLowerCase();
  const available=req.query.available===undefined?true:req.query.available==='true';
  const donorQuery={statusLookup:makeBlindIndex('status','Approved')};if(group)donorQuery.bloodGroupLookup=makeBlindIndex('bloodGroup',group);
  const donors=await Donor.find(donorQuery);
  const results=donors.filter(d=>(!group||normalizeGroup(d.bloodGroup)===group)&&(!location||String(d.location||'').toLowerCase().includes(location))&&(available?d.availability===true:true));
  res.json(results.slice(0,100));
 }catch(err){res.status(500).json({message:'Donor search failed',details:err.message});}
});
router.post('/',auth,async(req,res)=>{
 try{
  const {name,bloodGroup,location,phone,coordinates,lastDonationDate,availabilityStatus,availability}=req.body;
  for(const [field,value,max] of [['name',name,100],['location',location,200],['phone',phone,30]]){
   if(value!==undefined&&(typeof value!=='string'||!value.trim()||value.trim().length>max))return res.status(400).json({message:`Invalid ${field}`});
  }
  if(bloodGroup&&!['O+','O-','A+','A-','B+','B-','AB+','AB-'].includes(bloodGroup))return res.status(400).json({message:'Invalid blood group'});
  if(availabilityStatus&&!['Available','Unavailable','Donated Recently'].includes(availabilityStatus))return res.status(400).json({message:'Invalid availability status'});
  if(availability!==undefined&&typeof availability!=='boolean')return res.status(400).json({message:'Availability must be true or false'});
  if(availabilityStatus!==undefined&&availability!==undefined&&availability!==(availabilityStatus==='Available'))return res.status(400).json({message:'Availability boolean must match availability status'});
  if(lastDonationDate&&Number.isNaN(new Date(lastDonationDate).getTime()))return res.status(400).json({message:'Invalid last donation date'});
  if(coordinates){const c=coordinates.coordinates;if(coordinates.type!=='Point'||!Array.isArray(c)||c.length!==2||!Number.isFinite(Number(c[0]))||!Number.isFinite(Number(c[1]))||Math.abs(Number(c[0]))>180||Math.abs(Number(c[1]))>90)return res.status(400).json({message:'Invalid GeoJSON coordinates'});}
  const existing=await Donor.findOne({userId:req.user._id});
  let finalCoordinates=coordinates||existing?.coordinates||null;
  if(!coordinates&&location){
   const c=getCoordinatesByRegion(location);
   if(c)finalCoordinates={type:'Point',coordinates:[c.longitude,c.latitude]};
   else if(existing&&String(location).trim().toLowerCase()!==String(existing.location||'').trim().toLowerCase())finalCoordinates=null;
  }
  if(!req.user.isDonor){req.user.isDonor=true;if(!req.user.isRecipient&&req.user.role!=='admin')req.user.role='donor';await req.user.save();}
  const resolvedAvailabilityStatus=availabilityStatus
    || (availability!==undefined ? (availability ? 'Available' : 'Unavailable') : null)
    || existing?.availabilityStatus
    || 'Available';
  const resolvedAvailability=resolvedAvailabilityStatus==='Available';
  const data={userId:req.user._id,name:name||req.user.name,bloodGroup:bloodGroup||req.user.bloodGroup,location:location||req.user.location,phone:phone||req.user.phone,coordinates:finalCoordinates,lastDonationDate:lastDonationDate||existing?.lastDonationDate||undefined,availability:resolvedAvailability,availabilityStatus:resolvedAvailabilityStatus};
  let donor;
  if(existing){Object.assign(existing,data);donor=existing;await donor.save();}
  else donor=await Donor.create({...data,status:'Pending'});
  res.status(201).json(donor);
 }catch(err){res.status(400).json({message:'Could not create/update donor profile',details:err.message});}
});
router.get('/me',auth,async(req,res)=>{
 const donor=await Donor.findOne({userId:req.user._id});if(!donor)return res.status(404).json({message:'Donor profile not found'});res.json(donor);
});
router.patch('/:id/availability',auth,async(req,res)=>{
 try{
  const donor=await Donor.findById(req.params.id);if(!donor)return res.status(404).json({message:'Donor not found'});
  if(String(donor.userId)!==String(req.user._id)&&req.user.role!=='admin')return res.status(403).json({message:'Forbidden'});
  if(req.body.availability!==undefined&&typeof req.body.availability!=='boolean')return res.status(400).json({message:'Availability must be true or false'});
  if(req.body.availabilityStatus!==undefined&&!['Available','Unavailable','Donated Recently'].includes(req.body.availabilityStatus))return res.status(400).json({message:'Invalid availability status'});
  if(req.body.availabilityStatus!==undefined&&req.body.availability!==undefined&&req.body.availability!==(req.body.availabilityStatus==='Available'))return res.status(400).json({message:'Availability boolean must match availability status'});
  if(req.body.availabilityStatus!==undefined){donor.availabilityStatus=req.body.availabilityStatus;donor.availability=req.body.availabilityStatus==='Available';}
  else if(req.body.availability!==undefined){donor.availability=req.body.availability;donor.availabilityStatus=req.body.availability?'Available':'Unavailable';}
  if(req.body.lastDonationDate!==undefined){if(req.body.lastDonationDate&&Number.isNaN(new Date(req.body.lastDonationDate).getTime()))return res.status(400).json({message:'Invalid last donation date'});donor.lastDonationDate=req.body.lastDonationDate;}
  await donor.save();res.json({message:'Availability updated',donor});
 }catch(err){res.status(400).json({message:'Availability update failed',details:err.message});}
});
router.patch('/:id/status',auth,requireRole('admin'),async(req,res)=>{
 try{
  const {status}=req.body;if(!['Pending','Approved','Rejected'].includes(status))return res.status(400).json({message:'Invalid donor status'});
  const donor=await Donor.findById(req.params.id);if(!donor)return res.status(404).json({message:'Donor not found'});
  donor.status=status;await donor.save();
  await logEvent(status==='Approved'?'DONOR_APPROVED':status==='Rejected'?'DONOR_REJECTED':'DONOR_STATUS_UPDATE',{donorId:donor._id,metadata:{status:donor.status}});
  const user=donor.userId?await User.findById(donor.userId):null;
  if(user?.email){const {sendEmailNotification}=require('../utils/notifications');await sendEmailNotification(user.email,`Donor Registration ${status}`,`Your donor registration status is now ${status}.`);}
  res.json({message:'Donor status updated',donor});
 }catch(err){res.status(400).json({message:'Donor status update failed',details:err.message});}
});
router.get('/',auth,requireRole('admin'),async(req,res)=>{
 const donors=await Donor.find().populate('userId').sort('-createdAt');res.json(donors);
});
router.get('/:id',auth,async(req,res)=>{
 try{
  const donor=await Donor.findById(req.params.id);if(!donor)return res.status(404).json({message:'Donor not found'});
  if(req.user.role!=='admin'&&!req.user.isRecipient&&String(donor.userId)!==String(req.user._id))return res.status(403).json({message:'Forbidden'});
  res.json(donor);
 }catch(err){res.status(400).json({message:'Invalid donor ID'});}
});
module.exports=router;
