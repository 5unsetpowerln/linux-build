#!/usr/bin/env bash

COMMIT="v6.1.44"
KCHECKSEC="kchecksec.txt"
OPTION_JSON="kchecksec.json"
LINUX="linux-stable"
LLVM_VERSION=18


cd ${LINUX}
git checkout ${COMMIT}
cd ..

python kchecksec2json.py ${KCHECKSEC} > ${OPTION_JSON}
python json2option.py ${LINUX} ${OPTION_JSON}

cd ${LINUX}
LLVM=1 LLVM_PREFIX=/usr/lib/llvm${LLVM_VERSION}/bin/ make olddefconfig
LLVM=1 LLVM_PREFIX=/usr/lib/llvm${LLVM_VERSION}/bin/ vng --build --skip-config
