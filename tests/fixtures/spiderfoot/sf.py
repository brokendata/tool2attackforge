"""Native CLI test double; not a vendored SpiderFoot installation."""
import argparse
import os
from spiderfoot import SpiderFootDb, SpiderFootCorrelator
p = argparse.ArgumentParser()
p.add_argument('-C', '--correlate')
a = p.parse_args()
db = SpiderFootDb({'__database': os.environ['SF_TEST_DB']})
c = SpiderFootCorrelator(db, a.correlate)
c.run_correlations()
