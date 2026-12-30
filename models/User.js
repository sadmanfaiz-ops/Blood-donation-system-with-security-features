const mongoose=require('mongoose');
const bcrypt=require('bcryptjs');
const {hashPassword,verifyPassword}=require('../security/password');
const secure=require('../security/encryptedSchema');
const userSchema=new mongoose.Schema({
 name:{type:mongoose.Schema.Types.Mixed,required:true},
 email:{type:mongoose.Schema.Types.Mixed,required:true},
 emailLookup:{type:String,unique:true,sparse:true},
 password:{type:String,required:true,minlength:8},
 bloodGroup:{type:mongoose.Schema.Types.Mixed,required:true},
 phone:{type:mongoose.Schema.Types.Mixed,required:true},
 location:{type:mongoose.Schema.Types.Mixed,required:true},
 role:{type:mongoose.Schema.Types.Mixed,default:'donor',validate:v=>['admin','donor','recipient'].includes(v)},
 isDonor:{type:mongoose.Schema.Types.Mixed,default:false,validate:v=>typeof v==='boolean'},
 isRecipient:{type:mongoose.Schema.Types.Mixed,default:false,validate:v=>typeof v==='boolean'},
 status:{type:mongoose.Schema.Types.Mixed,default:'Active',validate:v=>['Active','Inactive'].includes(v)},
 lastLoginAt:{type:mongoose.Schema.Types.Mixed},
 donationCount:{type:mongoose.Schema.Types.Mixed,default:0,validate:v=>Number.isFinite(Number(v))&&Number(v)>=0},
 totalRequests:{type:mongoose.Schema.Types.Mixed,default:0,validate:v=>Number.isFinite(Number(v))&&Number(v)>=0}
},{timestamps:true});
userSchema.pre('save', function () {
  if (this.isModified('password')) {
    this.password = hashPassword(this.password);
  }
});
userSchema.methods.matchPassword=async function(input){
 const stored=String(this.password||'');
 if(stored.startsWith('pbkdf2-sha256$'))return verifyPassword(input,stored);
 return bcrypt.compare(input,stored);
};
userSchema.methods.upgradeLegacyPassword=async function(input){
 if(!String(this.password||'').startsWith('pbkdf2-sha256$')){this.password=input;await this.save();}
};
secure(userSchema,{
 fields:{name:'RSA',email:'RSA',bloodGroup:'ECC',phone:'RSA',location:'RSA',role:'RSA',isDonor:'RSA',isRecipient:'RSA',status:'RSA',lastLoginAt:'RSA',donationCount:'RSA',totalRequests:'RSA'},
 indexes:{email:'emailLookup'},
 integrityFields:['password','role','status','isDonor','isRecipient','donationCount','totalRequests']
});
userSchema.set('toJSON',{transform(_doc,ret){delete ret.password;delete ret.integrityMac;delete ret.integrityVersion;delete ret.emailLookup;return ret;}});
userSchema.set('toObject',{transform(_doc,ret){delete ret.password;delete ret.integrityMac;delete ret.integrityVersion;delete ret.emailLookup;return ret;}});
module.exports=mongoose.model('User',userSchema);
