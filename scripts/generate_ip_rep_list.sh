#!/bin/sh
# Generate list of all IPs in NERD's database with their reputation scores
# (only those with non-zero reputation are listed)
# Output a plain-text file with "<ip>,<rep>" per line
# Output goes to stdout.
#
# Takes one parameter - rep. access level (public/full)

if [[ "$1" = "public" ]]; then
  rep_attr="_rep_public"
elif [[ "$1" = "full" ]]; then
  rep_attr="_rep_full"
else
  echo "ERROR"
  echo "ERROR: rep_access must be either public or full" >&2
  exit 1
fi

echo "# All IP addresses and their reputation scores in NERD database. Generated at $(date -u '+%Y-%m-%d %H:%M UTC')"

# grep is used because mongosh puts an empty line at the end that we don't want there
mongosh "$(cat /etc/nerd/mongodb_credentials)" --quiet --eval '
function int2ip (ipInt) {
  return ( (ipInt>>>24) + "." + (ipInt>>16 & 255) + "." + (ipInt>>8 & 255) + "." + (ipInt & 255) );
}
db.ip.find({'"$rep_attr"': {$gt: 0}}, {'"$rep_attr"': 1}).sort({'"$rep_attr"': -1}).forEach( function(rec) { print(int2ip(rec._id) + "," + rec.'"$rep_attr"'.toFixed(3)); } );
' | grep -v "^$"