const mongoose=require('mongoose');
const secure=require('../security/encryptedSchema');
const donorSchema=new mongoose.Schema({
 userId:{type:mongoose.Schema.Types.ObjectId,ref:'User',index:true},
 name:{type:mongoose.Schema.Types.Mixed,required:true},
 bloodGroup:{type:mongoose.Schema.Types.Mixed,required:true},
 bloodGroupLookup:{type:String,index:true},
 location:{type:mongoose.Schema.Types.Mixed,required:true},
 locationLookup:{type:String,index:true},
 phone:{type:mongoose.Schema.Types.Mixed,required:true},
 availability:{type:mongoose.Schema.Types.Mixed,default:true},
 availabilityStatus:{type:mongoose.Schema.Types.Mixed,default:'Available'},
 status:{type:mongoose.Schema.Types.Mixed,default:'Pending',validate:v=>['Pending','Approved','Rejected'].includes(v)},
 statusLookup:{type:String,index:true},
 lastDonationDate:{type:mongoose.Schema.Types.Mixed},
 coordinates:{type:mongoose.Schema.Types.Mixed},
 latitude:{type:mongoose.Schema.Types.Mixed},
 longitude:{type:mongoose.Schema.Types.Mixed}
},{timestamps:true});
secure(donorSchema,{
 fields:{name:'ECC',bloodGroup:'ECC',location:'ECC',phone:'ECC',availability:'ECC',availabilityStatus:'ECC',status:'ECC',lastDonationDate:'ECC',coordinates:'ECC',latitude:'ECC',longitude:'ECC'},
 indexes:{bloodGroup:'bloodGroupLookup',location:'locationLookup',status:'statusLookup'},
 integrityFields:['userId']
});
module.exports=mongoose.model('Donor',donorSchema);
