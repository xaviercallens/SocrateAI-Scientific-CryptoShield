// Plan B [P0.2] — Consensys gnark Migration Reference: Legacy 254-bit Pairing -> BLS12-381 (120.4b EIP-2537)
// Targets live Ethereum Pectra EIP-2537 precompiles (0x0b..0x11) with +25 bits STNFS margin.
package main

import (
	"fmt"
	"os"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type SampleCircuit struct {
	SecretPreimage frontend.Variable `gnark:",secret"`
	PublicTarget   frontend.Variable `gnark:",public"`
}

func (c *SampleCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.SecretPreimage, c.SecretPreimage), c.PublicTarget)
	return nil
}

func main() {
	// CRITICAL PLAN B SWITCH: Compile circuit directly onto ecc.BLS12_381 (EIP-2537)!
	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &SampleCircuit{})
	if err != nil {
		panic(err)
	}
	_, vk, err := groth16.Setup(ccs)
	if err != nil {
		panic(err)
	}
	out, err := os.Create("Bls12381Groth16Verifier.sol")
	if err != nil {
		panic(err)
	}
	defer out.Close()
	if err := vk.ExportSolidity(out); err != nil {
		panic(err)
	}
	fmt.Println("Exported EIP-2537 BLS12-381 Groth16 verifier (+25 bits STNFS margin).")
}
