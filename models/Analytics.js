const mongoose=require('mongoose');
const secure=require('../security/encryptedSchema');
const analyticsSchema=new mongoose.Schema({
 eventType:{type:String,enum:['REQUEST_CREATED','DONOR_APPROVED','DONOR_REJECTED','DONOR_STATUS_UPDATE','NOTIFICATION_SENT','REQUEST_FULFILLED','USER_SIGNUP','USER_LOGIN','SESSION_CREATED','SESSION_REVOKED','KEY_ROTATED','INTEGRITY_FAILURE','LOGIN_FAILED','OTP_SENT','OTP_VERIFIED','OTP_FAILED','PASSWORD_CHANGED'],required:true,index:true},
 userId:{type:mongoose.Schema.Types.ObjectId,ref:'User'},
 donorId:{type:mongoose.Schema.Types.ObjectId,ref:'Donor'},
 requestId:{type:mongoose.Schema.Types.ObjectId,ref:'BloodRequest'},
 metadata:{type:mongoose.Schema.Types.Mixed},
 timestamp:{type:Date,default:Date.now,index:true},
 ipAddress:{type:mongoose.Schema.Types.Mixed}
},{timestamps:true});
secure(analyticsSchema,{fields:{metadata:'ECC',ipAddress:'RSA'},integrityFields:['eventType','userId','donorId','requestId','timestamp']});
module.exports=mongoose.model('Analytics',analyticsSchema);
