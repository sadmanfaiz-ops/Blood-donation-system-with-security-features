const mongoose=require('mongoose');
const secure=require('../security/encryptedSchema');
const donationSchema=new mongoose.Schema({
 donorId:{type:mongoose.Schema.Types.ObjectId,ref:'Donor',required:true,index:true},
 recipientId:{type:mongoose.Schema.Types.ObjectId,ref:'User'},
 donationDate:{type:mongoose.Schema.Types.Mixed,required:true},
 units:{type:mongoose.Schema.Types.Mixed,default:1},
 location:{type:mongoose.Schema.Types.Mixed,required:true},
 notes:{type:mongoose.Schema.Types.Mixed}
},{timestamps:true});
secure(donationSchema,{fields:{donationDate:'ECC',units:'ECC',location:'ECC',notes:'ECC'},integrityFields:['donorId','recipientId']});
module.exports=mongoose.model('DonationRecord',donationSchema);
