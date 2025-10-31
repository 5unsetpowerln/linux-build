#!/usr/bin/env bash

COMMIT="v6.1.44"
KCHECKSEC="kchecksec.txt"
OPTION_JSON="kchecksec.json"
LINUX="linux-stable"


cd ${LINUX}
git checkout ${COMMIT}
cd ..

python kchecksec2json.py ${KCHECKSEC} > ${OPTION_JSON}
python json2option.py ${LINUX} ${OPTION_JSON}

cd ${LINUX}
make olddefconfig
vng --build --skip-config --force
