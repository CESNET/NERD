"""
NERD module summarizing all information about an entity into its reputation score.

Should be triggered at least once a day for every address.
"""

from core.basemodule import NERDModule
import common.config
import g

import datetime
import math
import os


def nonlin(val, scale, coef=0.5, max=20):
    """Nonlinear transformation of [0,inf) to [0,1)"""
    if (val_s := float(val) / scale) > max:
        return 1.0
    else:
        return 1 - coef**val_s


def partial_reputation(num_events, num_detectors, coef_events, coef_detectors, scale_events, scale_detectors, date_range, time_decay, half_life=1):
    """
    Compute partial reputation
    """
    if not num_events:
        return 0.0

    # Compute daily reputation and apply time decay
    sum_weight = 0.0
    rep = 0.0
    for d in range(0, date_range):
        daily_rep = nonlin(num_events[d], scale_events, coef_events)
        if num_detectors:
            daily_rep *= nonlin(num_detectors[d], scale_detectors, coef_detectors)
        if time_decay == "linear":
            weight = float(date_range - d) / date_range # Weight decreases linearly with age
        elif time_decay == "half_life":
            weight = 0.5 ** (float(d) / half_life) # Weights are computed as 2^-(age/half_life)
        else:
            weight = 1 # No time decay
        sum_weight += weight
        rep += daily_rep * weight

    # Final score is the weighted average of daily reputation
    return rep / sum_weight if sum_weight else 0.0


def make_handler(fn):
    def handler(ekey, rec, updates):
        etype, key = ekey
        if etype != "ip":
            return None
        today = datetime.datetime.now(datetime.timezone.utc)
        return fn(rec, today)
    handler.__name__ = fn.__name__
    return handler


class Reputation(NERDModule):
    """
    Module estimating reputation score of IPs.

    TODO better description
    """

    def __init__(self):
        # Load config
        common_config_file = os.path.join(g.config_base_path, g.config.get("common_config"))
        reputation_config_file = os.path.join(g.config_base_path, g.config.get("reputation_config"))
        self.config = common.config.read_config(reputation_config_file)
        self.max_event_history = int(common.config.read_config(common_config_file).get("max_event_history", 30))
        self.sources_public = self.config.get('enabled_sources.public')
        self.sources_full = self.sources_public + self.config.get('enabled_sources.trusted')
        self.enabled_source_modules = set(s.split('/')[0] for s in self.sources_full)

        # Load reputation parameters for each source
        self.source_params = {}
        for src in self.config.get("source_params"):
            self.source_params[src] = {}
            self.source_params[src]["coef_events"] = float(self.config.get(f"source_params.{src}.coef_events", 0.5))
            self.source_params[src]["coef_detectors"] = float(self.config.get(f"source_params.{src}.coef_detectors", 0.5))
            self.source_params[src]["scale_events"] = float(self.config.get(f"source_params.{src}.scale_events", 1))
            self.source_params[src]["scale_detectors"] = float(self.config.get(f"source_params.{src}.scale_detectors", 1))
            self.source_params[src]["date_range"] = int(self.config.get(f"source_params.{src}.history.date_range", self.max_event_history))
            if (time_decay := self.config.get(f"source_params.{src}.history.time_decay", "none")).startswith("half_life"):
                time_decay, half_life = time_decay.split(":")
                self.source_params[src]["half_life"] = float(half_life)
            self.source_params[src]["time_decay"] = time_decay

        # Load blacklists config (blacklists, primary blacklists, dns blacklists) and prepare the severity of each blacklist
        bl_cfg_files = [os.path.join(g.config_base_path, g.config.get(file)) for file in [
            "p_bl_config",
            "bl_config",
            "dnsbl"
        ]]
        all_blacklists = []
        for file in bl_cfg_files:
            cfg = common.config.read_config(file)
            if "iplists" in cfg:
                all_blacklists.extend(cfg["iplists"])
            elif "dnsbl" in cfg:
                all_blacklists.extend(
                    item
                    for dnsbl in cfg["dnsbl"].values()
                    for item in dnsbl.values()
                )
        self.blacklists_severity = {
            bl_conf["id"]: bl_conf.get("severity", 0)
            for bl_conf in all_blacklists
        }

        # Register handler functions
        g.um.register_handler(
            self.rep_total,
            "ip",
            [
                "_rep_warden",
                "_rep_dshield",
                "_rep_blacklists",
                "_rep_otx_public",
                "_rep_otx_full",
                "_rep_misp_public",
                "_rep_misp_full",
            ],
            ("_rep_public", "_rep_full")
        )
        g.um.register_handler(
            make_handler(self.rep_warden),
            "ip",
            ("!every1d", "events_meta.total"),
            ("_rep_warden",)
        )
        g.um.register_handler(
            make_handler(self.rep_dshield),
            "ip",
            ("!every1d", "dshield"),
            ("_rep_dshield",)
        )
        g.um.register_handler(
            make_handler(self.rep_blacklists),
            "ip",
            ("!every1d", "bl"),
            ("_rep_blacklists",)
        )
        g.um.register_handler(
            make_handler(self.rep_otx),
            "ip",
            ("!every1d", "otx_pulses"),
            ("_rep_otx_public", "_rep_otx_full")
        )
        g.um.register_handler(
            make_handler(self.rep_misp),
            "ip",
            ("!every1d", "misp_events"),
            ("_rep_misp_public", "_rep_misp_full")
        )

    def rep_total(self, ekey, rec, updates):
        """Handler function to compute total reputation"""
        etype, key = ekey
        if etype != "ip":
            return None

        p_ok_warden = (1 - (rec.get(f"_rep_warden", 0) * float(self.config.get(f"source_params.warden.trust_factor", 1)))) if "warden" in self.enabled_source_modules else 1
        p_ok_dshield = (1 - (rec.get(f"_rep_dshield", 0) * float(self.config.get(f"source_params.dshield.trust_factor", 1)))) if "dshield" in self.enabled_source_modules else 1
        p_ok_blacklists = (1 - (rec.get(f"_rep_blacklists", 0) * float(self.config.get(f"source_params.blacklists.trust_factor", 1)))) if "blacklists" in self.enabled_source_modules else 1
        p_ok_otx_public = (1 - (rec.get(f"_rep_otx_public", 0) * float(self.config.get(f"source_params.otx.trust_factor", 1)))) if "otx" in self.enabled_source_modules else 1
        p_ok_otx_full = (1 - (rec.get(f"_rep_otx_full", 0) * float(self.config.get(f"source_params.otx.trust_factor", 1)))) if "otx" in self.enabled_source_modules else 1
        p_ok_misp_public = (1 - (rec.get(f"_rep_misp_public", 0) * float(self.config.get(f"source_params.misp.trust_factor", 1)))) if "misp" in self.enabled_source_modules else 1
        p_ok_misp_full = (1 - (rec.get(f"_rep_misp_full", 0) * float(self.config.get(f"source_params.misp.trust_factor", 1)))) if "misp" in self.enabled_source_modules else 1

        rep_public = 1 - math.prod([
            p_ok_warden,
            p_ok_dshield,
            p_ok_blacklists,
            p_ok_otx_public,
            p_ok_misp_public
        ])

        rep_full = 1 - math.prod([
            p_ok_warden,
            p_ok_dshield,
            p_ok_blacklists,
            p_ok_otx_full,
            p_ok_misp_full
        ])

        return [
            ("set", "_rep_public", rep_public),
            ("set", "_rep_full", rep_full)
        ]

    def rep_warden(self, rec, today):
        """Handler function to compute partial reputation from Warden data"""
        date_range = self.source_params["warden"]["date_range"]
        if not (records := rec.get("events")) or not date_range:
            return None
        num_events = [0 for _ in range(date_range)]
        set_nodes = [set() for _ in range(date_range)]
        for evtrec in records:
            event_date = evtrec["date"]
            event_date = datetime.date(int(event_date[0:4]), int(event_date[5:7]), int(event_date[8:10]))
            if (age := (today.date() - event_date).days) >= date_range:
                continue
            num_events[age] += evtrec["n"]
            set_nodes[age].add(evtrec["node"])
        reputation = partial_reputation(num_events, [len(s) for s in set_nodes], **self.source_params["warden"])
        return [("set", f"_rep_warden", reputation)]

    def rep_dshield(self, rec, today):
        """Handler function to compute partial reputation from Dshield data"""
        date_range = self.source_params["dshield"]["date_range"]
        if not (records := rec.get("dshield")) or not date_range:
            return None
        num_reports = [0 for _ in range(date_range)]
        num_targets = [0 for _ in range(date_range)]
        for r in records:
            rec_date, reports, targets = r.values()
            rec_date = datetime.date(int(rec_date[0:4]), int(rec_date[5:7]), int(rec_date[8:10]))
            if (age := (today.date() - rec_date).days) >= date_range:
                continue
            num_reports[age] += reports
            num_targets[age] += targets
        reputation = partial_reputation(num_reports, num_targets, **self.source_params["dshield"])
        return [("set", f"_rep_dshield", reputation)]

    def rep_blacklists(self, rec, today):
        """Handler function to compute partial reputation from blacklists data"""
        date_range = self.source_params["blacklists"]["date_range"]
        if not (records := rec.get("bl")):
            return None
        blacklists = [set() for _ in range(date_range)]
        for blrec in records:
            for rec_date in blrec["h"]:
                rec_date = rec_date.replace(tzinfo=datetime.timezone.utc) # timestamps in DB are offset-naive
                if (age := (today - rec_date).days) >= date_range:
                    continue
                blacklists[age].add(blrec["n"])
        evidence_points = [0] * len(blacklists)
        for d in evidence_points:
            for bl in blacklists[d]:
                e = self.blacklists_severity.get(bl, 0)
                evidence_points[d] += e
        reputation = partial_reputation(evidence_points, None, **self.source_params["blacklists"])
        return [("set", f"_rep_blacklists", reputation)]

    def rep_otx(self, rec, today):
        """Handler function to compute partial reputation from OTX data"""
        tlps_public = [s.split('/tlp-')[-1] for s in self.sources_public if s.startswith("otx")]
        tlps_full = [s.split('/tlp-')[-1] for s in self.sources_full if s.startswith("otx")]
        rep_public = partial_reputation(self.get_otx_data(rec, tlps_public), None, **self.source_params["otx"])
        rep_full = partial_reputation(self.get_otx_data(rec, tlps_full), None, **self.source_params["otx"])
        return [
            ("set", f"_rep_otx_public", rep_public),
            ("set", f"_rep_otx_full", rep_full)
        ]

    def get_otx_data(self, rec, allowed_tlps):
        """Get the number of OTX pulses for each day of the date range"""
        today = datetime.datetime.now(datetime.timezone.utc)
        date_range = self.source_params["otx"]["date_range"]
        if not (records := rec.get("otx_pulses")):
            return None
        num_pulses = [0 for _ in range(date_range)]
        for pulse in records:
            if pulse["tlp"] not in allowed_tlps:
                continue
            rec_date = pulse["pulse_created"].replace(tzinfo=datetime.timezone.utc) # timestamps in DB are offset-naive
            if (age := (today - rec_date).days) >= date_range:
                continue
            num_pulses[age] += 1
        return num_pulses

    def rep_misp(self, rec, today):
        """Handler function to compute partial reputation from MISP data"""
        tlps_public = [s.split('/tlp-')[-1] for s in self.sources_public if s.startswith("misp")]
        tlps_full = [s.split('/tlp-')[-1] for s in self.sources_full if s.startswith("misp")]
        rep_public = partial_reputation(self.get_misp_data(rec, tlps_public), None, **self.source_params["misp"])
        rep_full = partial_reputation(self.get_misp_data(rec, tlps_full), None, **self.source_params["misp"])
        return [
            ("set", f"_rep_misp_public", rep_public),
            ("set", f"_rep_misp_full", rep_full)
        ]

    def get_misp_data(self, rec, allowed_tlps):
        """Get the number of MISP events for each day of the date range"""
        today = datetime.datetime.now(datetime.timezone.utc)
        date_range = self.source_params["misp"]["date_range"]
        if not (records := rec.get("misp_events")):
            return None
        num_events = [0 for _ in range(date_range)]
        for misp_event in records:
            if misp_event["tlp"] not in allowed_tlps:
                continue
            event_date = misp_event["date"]
            if event_date.tzinfo is None:
                event_date = event_date.replace(tzinfo=datetime.timezone.utc)
            if (age := (today - event_date).days) >= date_range:
                continue
            num_events[age] += 1
        return num_events
