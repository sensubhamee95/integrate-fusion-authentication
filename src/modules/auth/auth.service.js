'use strict';
const { UserService } = require('../user/user.service');
const autoBind = require('auto-bind');
const mongoose = require('mongoose');
const { CalmError } = require('../../../system/core/CalmError');

const axios = require('axios');
const jwt = require('jsonwebtoken');
const jwksClient = require('jwks-rsa');
// Initialize JWKS client
const client = jwksClient({
    jwksUri: 'http://localhost:9011/.well-known/jwks.json',
    cache: true,
    cacheMaxEntries: 5,
    cacheMaxAge: 60000000, // 10 minutes
});



class AuthService {
    constructor(model, userModel) {
        this.model = model;
        this.userService = new UserService(userModel);
        this.userModel = userModel;
        autoBind(this);
    }

    /**
     *
     * @param email: String
     * @param password: String
     * @returns {Promise<any>}
     */

    async login(email, password) {
        const { data } = await this.userService.findByEmail(email, true);
        const user = data;
        if (!user) {
            throw new CalmError('VALIDATION_ERROR', 'Invalid Email');
        }

        try {
            const tokenData = await this.postLogin(user);
            return { data: tokenData.toJSON() };

        } catch (e) {
            throw e;
        }
    }
    async postLogin(user) {
        try {
            const response = await axios.post('http://localhost:9011/api/login', {
                loginId: "rakesh@gmail.com",
                password: "Rakesh@12345",
                applicationId: process.env.FUSION_AUTH_APPLICATION_ID
            }, {
                headers: {
                    'Content-Type': 'application/json',
                    "Authorization": process.env.FUSION_AUTHORIZATION_KEY_VALUE
                }
            });
            const token = response.data.token;
            await this.model.create({
                token,
                user: new mongoose.Types.ObjectId(user._id)
            });
            return await this.model.findOne({ token }).populate('user');

        } catch (e) {
            throw e;
        }
    };

    // Function to get the signing key
    getKey(header, callback) {
        client.getSigningKey(header.kid, (err, key) => {
            if (err) {
                return callback(err);
            }
            const signingKey = key.publicKey || key.rsaPublicKey;
            callback(null, signingKey);
        });
    };

    async register(data) {
        try {
            const { password, ...userWithoutPassword } = data;
            //  Save user in your MongoDB
            const user = await this.userService.insert(userWithoutPassword);
            //  Register the same user in FusionAuth
            const fusionAuthResponse = await axios.post(
                'http://localhost:9011/api/user/registration',
                {
                    user: {
                        // id: user.data._id.toString(),
                        email: data.email,
                        password: data.password,
                        name: data.name
                    },
                    registration: {
                        applicationId: process.env.FUSION_AUTH_APPLICATION_ID
                    }
                },
                {
                    headers: {
                        'Content-Type': 'application/json',
                        'Authorization': process.env.FUSION_AUTHORIZATION_KEY_VALUE
                    }
                }
            );
            return {
                'data': fusionAuthResponse.data.user
            };
        } catch (error) {
            throw error;
        }
    }

    async changePassword(id, data) {
        try {
            return await this.userService.updatePassword(id, data);
        } catch (error) {
            throw error;
        }
    }

    async getProfile(id) {
        try {
            const userData = await this.userService.get(id);
            return { 'data': userData.data };
        } catch (error) {
            throw error;
        }
    }

    async updateProfile(id, data) {
        try {
            return await this.userService.updateProfile(id, data);
        } catch (error) {
            throw error;
        }
    }

    async updateUser(id, data) {
        try {
            delete data.password;
            return await this.userService.update(id, data);
        } catch (error) {
            throw error;
        }
    }

    async logout(token) {
        try {
            return await this.model.deleteOne({ token });
        } catch (error) {
            throw error;
        }
    }

    async checkLogin(token) {
        try {
            if (!token) {
                return res.status(401).json({
                    error: 'No token provided'
                });
            }
            // Verify the JWT token
            jwt.verify(token, this.getKey, {
                audience: process.env.FUSION_AUTH_APPLICATION_ID,
                issuer: 'http://localhost:9011',
                algorithms: ['RS256']
            }, (err, decoded) => {
                if (err) {
                    throw new CalmError('UNAUTHORIZED_ERROR');
                }

                // Token is valid, attach user info to request
                req.user = decoded;
                // req.userId = decoded.sub; 
                // req.userEmail = decoded.email;
            });

        } catch (error) {
            throw new CalmError('UNAUTHORIZED_ERROR');
        }
    }

    async requestPasswordReset(email) {
        try {
            const { data } = await this.userService.findByEmail(email);
            const otp = this.getRandomInt(111111, 999999);
            data.otp = otp;
            const expiry = new Date();
            expiry.setMinutes(expiry.getMinutes() + 30);
            data.otpExpiry = expiry;
            data.save();
            return { otp };
        } catch (e) {
            throw e;
        }
    }

    async resetPassword(email, otp, password) {
        try {
            const { data } = await this.userService.findByEmail(email);
            if (data.otp !== otp) {
                throw new CalmError('VALIDATION_ERROR', 'Invalid OTP');
            }
            if (data.otpExpiry < new Date()) {
                throw new CalmError('VALIDATION_ERROR', 'OTP Expired');
            }
            data.otp = '';
            data.otpExpiry = null;
            data.save();
            return await this.changePassword(data._id, password);
        } catch (e) {
            throw e;
        }
    }

    /**
     * Returns a random integer between min (inclusive) and max (inclusive).
     * The value is no lower than min (or the next integer greater than min
     * if min isn't an integer) and no greater than max (or the next integer
     * lower than max if max isn't an integer).
     * Using Math.round() will give you a non-uniform distribution!
     */
    getRandomInt(min, max) {
        // eslint-disable-next-line no-param-reassign
        min = Math.ceil(min);
        // eslint-disable-next-line no-param-reassign
        max = Math.floor(max);
        return Math.floor(Math.random() * (max - min + 1)) + min;
    }

}

module.exports = { AuthService };
