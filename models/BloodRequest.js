const mongoose=require('mongoose');
const secure=require('../security/encryptedSchema');
const bloodRequestSchema=new mongoose.Schema({
 recipientId:{type:mongoose.Schema.Types.ObjectId,ref:'User',required:true,index:true},
 bloodGroup:{type:mongoose.Schema.Types.Mixed,required:true},
 quantityRequired:{type:mongoose.Schema.Types.Mixed,required:true},
 hospitalName:{type:mongoose.Schema.Types.Mixed,required:true},
 location:{type:mongoose.Schema.Types.Mixed,required:true},
 urgencyLevel:{type:mongoose.Schema.Types.Mixed,required:true},
 description:{type:mongoose.Schema.Types.Mixed},
 status:{type:mongoose.Schema.Types.Mixed,default:'Pending',validate:v=>['Pending','Approved','Fulfilled','Cancelled'].includes(v)},
 statusLookup:{type:String,index:true},
 neededBefore:{type:mongoose.Schema.Types.Mixed}
},{timestamps:true,optimisticConcurrency:true});
secure(bloodRequestSchema,{
 fields:{bloodGroup:'ECC',quantityRequired:'ECC',hospitalName:'ECC',location:'ECC',urgencyLevel:'ECC',description:'ECC',status:'ECC',neededBefore:'ECC'},
 indexes:{status:'statusLookup'},
 integrityFields:['recipientId']
});
module.exports=mongoose.model('BloodRequest',bloodRequestSchema);
