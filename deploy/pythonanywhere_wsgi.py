# Paste this whole file into the WSGI configuration file shown on PythonAnywhere's "Web" tab
# (replace its contents), then edit the 6 values marked CHANGE. Do NOT commit a filled-in copy.
import os
import sys

USER = "CHANGE_YOUR_PYTHONANYWHERE_USERNAME"
PROJECT = f"/home/{USER}/blindsig-app"            # where you cloned the repository

sys.path.insert(0, PROJECT)

os.environ["BLINDSIG_DATA_DIR"] = f"/home/{USER}/blindsig-data"     # outside the git folder: survives updates
os.environ["BLINDSIG_KEY_PASSPHRASE"] = "CHANGE-random-32+-chars"   # never change after the first start
os.environ["BLINDSIG_JWT_SECRET"] = "CHANGE-random-32+-chars"
os.environ["BLINDSIG_ADMIN_TOKEN"] = "CHANGE-random-32+-chars"
os.environ["BLINDSIG_INVITE_CODE"] = "CHANGE-class-code"            # or "" to disable self-registration
os.environ["BLINDSIG_KEY_BITS"] = "3072"                            # 2048 uses less of the free CPU quota

from run import app as application  # noqa: E402  (PythonAnywhere looks for the name `application`)
