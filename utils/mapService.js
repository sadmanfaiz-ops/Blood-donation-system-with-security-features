const Donor=require('../models/Donor');
const {makeBlindIndex}=require('../security/cryptoService');
async function findNearbyDonors(bloodGroup,location){
 const group=String(bloodGroup||'').trim().toUpperCase(),area=String(location||'').trim().toLowerCase();
 const query={statusLookup:makeBlindIndex('status','Approved')};if(group)query.bloodGroupLookup=makeBlindIndex('bloodGroup',group);
 const donors=await Donor.find(query).populate('userId');
 return donors.filter(d=>d.availability===true&&(!group||String(d.bloodGroup||'').toUpperCase()===group)&&(!area||String(d.location||'').toLowerCase().includes(area)||area.includes(String(d.location||'').toLowerCase())));
}
module.exports={findNearbyDonors};
