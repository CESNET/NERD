// Set reputation score of each BGP prefix as an average of rep. scores of all
// IP addresses within it (including the noes not in DB, which heve rep.score=0)

// var cnt = db.bgppref.count();
// var i = 0;

db.ip.aggregate(
  [
    {$match: {"bgppref": {$exists: 1}}},
    {$project: {"bgppref": 1, "_rep_public": 1, "_rep_full": 1}},
    //{$limit: 50},
    {$group: {
      _id: "$bgppref",
      sum_rep_public: {$sum: "$_rep_public"},
      sum_rep_full: {$sum: "$_rep_full"}
    }},
  ],
  {allowDiskUse:true}
).forEach(function (x) {
  prefix_id = x["_id"];
  prefix_len = prefix_id.split("/")[1];
  prefix_size = 1 << (32 - prefix_len);
  avg_rep_public = x["sum_rep_public"] / prefix_size;
  avg_rep_full = x["sum_rep_full"] / prefix_size;
  db.bgppref.updateMany({"_id": prefix_id}, {"$set": {
    "_rep_public": avg_rep_public,
    "_rep_full": avg_rep_full
  }});
//   i += 1;
//   if (i % 1000 == 0) {
//     print("Done: "+i+"/"+cnt);
//   }
})
