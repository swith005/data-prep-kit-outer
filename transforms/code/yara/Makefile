REPOROOT=../../..
# Use make help, to see the available rules
include $(REPOROOT)/transforms/.make.cicd.targets

#
# This is intended to be included across the Makefiles provided within
# a given transform's directory tree, so must use compatible syntax.
#
################################################################################
# This defines the name of the transform and is used to match against
# expected files and is used to define the transform's image name.
TRANSFORM_NAME=$(shell basename `pwd`)

################################################################################

TRANSFORM_PYTHON_SRC="-m dpk_$(TRANSFORM_NAME).runtime"
TRANSFORM_RAY_SRC="-m dpk_$(TRANSFORM_NAME).ray.runtime"

venv::	.defaults.create-venv
	source venv/bin/activate && $(PIP) install -e $(REPOROOT)/data-processing-lib[ray,spark]
	source venv/bin/activate && $(PIP) install -e $(REPOROOT)/data-connector-lib
	if [ -e requirements.txt ]; then \
		source venv/bin/activate && $(PIP) install -r requirements.txt; \
	fi
	# Populate rules/ from the pinned sources in assets/sources.json. The tests use
	# the committed test-rules/, so a failed fetch (e.g. offline) only warns here.
	source venv/bin/activate && python scripts/fetch_rules.py || \
		echo "WARNING: fetching YARA rules failed; rules/ may be incomplete (tests do not need it)"

fetch-rules::
	python scripts/fetch_rules.py

test-data::
	python scripts/make_test_data.py

clean-rules::
	rm -rf rules
