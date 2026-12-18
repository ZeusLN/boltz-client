package boltz

import (
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/address/v2"
)

func ValidateAddress(network *Network, rawAddress string, currency Currency) error {
	if currency != CurrencyBtc {
		return errors.New("liquid is not supported in this build")
	}
	addr, err := address.DecodeAddress(rawAddress, network.Btc)
	if _, ok := addr.(*address.AddressPubKey); ok {
		err = errors.New("p2pk addresses are not allowed")
	}
	return err
}

func GetAddressCurrency(network *Network, addr string) (Currency, error) {
	if err := ValidateAddress(network, addr, CurrencyBtc); err == nil {
		return CurrencyBtc, nil
	}
	return "", fmt.Errorf("invalid address: %s", addr)
}
