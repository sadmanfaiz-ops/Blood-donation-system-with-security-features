const Analytics=require('../models/Analytics');
async function logEvent(eventType,data={}){
 try{
  const event=new Analytics({eventType,userId:data.userId,donorId:data.donorId,requestId:data.requestId,metadata:data.metadata,ipAddress:data.ipAddress});
  await event.save();return event;
 }catch(err){console.error('Analytics logging error:',err.message);return null;}
}
async function getAnalyticsSummary(startDate,endDate){
 try{
  const filter={};if(startDate||endDate)filter.timestamp={...(startDate?{$gte:new Date(startDate)}:{}),...(endDate?{$lte:new Date(endDate)}:{})};
  const events=await Analytics.find(filter).sort({timestamp:-1});
  const eventMap={},bloodMap={},locationMap={};
  for(const e of events){
   eventMap[e.eventType]=(eventMap[e.eventType]||0)+1;
   const bg=e.metadata?.bloodGroup,loc=e.metadata?.location;
   if(bg)bloodMap[bg]=(bloodMap[bg]||0)+1;
   if(loc)locationMap[loc]=(locationMap[loc]||0)+1;
  }
  return{totalEvents:events.length,eventCounts:Object.entries(eventMap).map(([_id,count])=>({_id,count})),bloodGroupStats:Object.entries(bloodMap).map(([_id,count])=>({_id,count})),locationStats:Object.entries(locationMap).map(([_id,count])=>({_id,count})),dateRange:{startDate,endDate}};
 }catch(err){console.error('Analytics summary error:',err.message);return null;}
}
async function getRecentEvents(limit=20){
 try{return await Analytics.find().sort({timestamp:-1}).limit(Math.min(Number(limit)||20,100)).populate('userId').populate('donorId').populate('requestId');}
 catch(err){console.error('Get recent events error:',err.message);return[];}
}
async function getNotificationStats(startDate,endDate){
 try{
  const filter={eventType:'NOTIFICATION_SENT'};if(startDate||endDate)filter.timestamp={...(startDate?{$gte:new Date(startDate)}:{}),...(endDate?{$lte:new Date(endDate)}:{})};
  const events=await Analytics.find(filter),map={};for(const e of events){const type=e.metadata?.notificationType||'UNKNOWN';map[type]=(map[type]||0)+1;}
  return{totalNotifications:events.length,byType:Object.entries(map).map(([_id,count])=>({_id,count}))};
 }catch(err){console.error('Notification stats error:',err.message);return null;}
}
module.exports={logEvent,getAnalyticsSummary,getRecentEvents,getNotificationStats};
