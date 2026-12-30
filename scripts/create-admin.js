require('dotenv').config();
const mongoose=require('mongoose');
const User=require('../models/User');
const keyManager=require('../security/keyManager');
const {makeBlindIndex}=require('../security/cryptoService');
(async()=>{
 try{
  keyManager.initialize();
  await mongoose.connect(process.env.MONGODB_URI||'mongodb://127.0.0.1:27017/blood_donation_db');
  const name=process.env.ADMIN_NAME,email=process.env.ADMIN_EMAIL,password=process.env.ADMIN_PASSWORD;
  if(!name||!email||!password||password.length<12||password.includes('CHANGE-THIS')||email.trim().toLowerCase()==='admin@example.com')throw new Error('Set a real ADMIN_NAME, a non-placeholder ADMIN_EMAIL and a strong ADMIN_PASSWORD (at least 12 characters) in .env first.');
  const emailLookup=makeBlindIndex('email',email.trim().toLowerCase());
  if(await User.findOne({emailLookup}))throw new Error('An account with this email already exists.');
  await User.create({name,email:email.trim().toLowerCase(),password,bloodGroup:'O+',phone:process.env.ADMIN_PHONE||'Not provided',location:process.env.ADMIN_LOCATION||'Admin office',role:'admin',isDonor:false,isRecipient:false});
  console.log('Admin account created. Sign in and complete email OTP verification.');
 }catch(e){console.error(e.message);process.exitCode=1;}
 finally{await mongoose.disconnect();}
})();
