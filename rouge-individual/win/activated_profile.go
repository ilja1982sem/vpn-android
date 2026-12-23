package main

import (
	"encoding/json"
	"errors"
	"rouge-vpn-windows/activation"
)

// activatedProfile substitutes only the confirmed personal UUID; the embedded
// template is never an alternate identity at runtime.
func activatedProfile(raw []byte, id string) ([]byte, error) {
	if !activation.Valid(id) {
		return nil, errors.New("Требуется персональная активация")
	}
	if _, _, err := config(raw); err != nil {
		return nil, err
	}
	var r obj
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	n := object(array(object(object(array(r["outbounds"])[0])["settings"])["vnext"])[0])
	object(array(n["users"])[0])["id"] = id
	return json.Marshal(r)
}
